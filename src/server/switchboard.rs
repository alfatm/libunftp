use crate::server::session::{Session, SharedSession};
use crate::server::shutdown::Notifier;
use dashmap::{DashMap, Entry};
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::Mutex;
use unftp_core::auth::UserDetail;
use unftp_core::storage::StorageBackend;

/// Identifies a passive listening port entry in the Switchboard that is associated with a specific
/// session. The key is constructed out of the external source IP of the client and the passive listening port that has
/// been reserved for the client via the 'PASV' command
#[derive(PartialEq, Eq, Hash, Clone, Debug)]
pub(crate) struct SwitchboardKey {
    source: IpAddr,
    port: u16,
}

impl SwitchboardKey {
    fn new(source: IpAddr, port: u16) -> Self {
        SwitchboardKey { source, port }
    }
}

impl From<&SocketAddrPair> for SwitchboardKey {
    fn from(connection: &SocketAddrPair) -> Self {
        SwitchboardKey::new(connection.source.ip(), connection.destination.port())
    }
}

type SessionHandle<S, U> = Weak<Mutex<Session<S, U>>>;

/// A passive port reserved for a session, for the data connection of the id `data_conn`. A connection to
/// the port is handed over with that id, so that the session closes it once it has set up another data
/// connection, by `PORT` or after giving up on this one: the client's address alone, which the key holds,
/// is shared by every client behind the same NAT.
#[derive(Debug)]
struct Reservation<S, U>
where
    S: StorageBackend<U>,
    U: UserDetail,
{
    session: SessionHandle<S, U>,
    data_conn: u64,
}

/// Connect clients to the right data channel
#[derive(Debug)]
pub(in crate::server) struct Switchboard<S, U>
where
    S: StorageBackend<U>,
    U: UserDetail,
{
    switchboard: Arc<DashMap<SwitchboardKey, Reservation<S, U>>>,
    port_range: RangeInclusive<u16>,
    logger: slog::Logger,
}

#[derive(Debug)]
pub(in crate::server) enum SwitchboardError {
    // SwitchBoardNotInitialized,
    EntryNotAvailable,
    // EntryCreationFailed,
    MaxRetriesError,
}

impl<S, U> Switchboard<S, U>
where
    S: StorageBackend<U> + 'static,
    U: UserDetail + 'static,
{
    pub fn new(logger: slog::Logger, passive_ports: RangeInclusive<u16>) -> Self {
        let board = Arc::new(DashMap::new());
        Self {
            switchboard: board,
            port_range: passive_ports,
            logger,
        }
    }

    pub fn start_scavenger(&self, shutdown_topic: Arc<Notifier>) {
        let board = self.switchboard.clone();
        let logger = self.logger.clone();
        tokio::spawn(async move {
            let mut shutdown_listener = shutdown_topic.subscribe().await;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {
                        slog::debug!(logger, "Scavenging switchboard");
                        board.retain(|_, reservation| {
                            let session_exists = reservation.session.upgrade().is_some();
                            if !session_exists {
                                slog::info!(logger, "Scavenging zombie switchboard entry (session gone)");
                            }
                            session_exists
                        });
                    }
                    _ = shutdown_listener.listen() => {
                        slog::info!(logger, "Switchboard scavenger shutting down.");
                        break;
                    }
                }
            }
        });
    }

    pub async fn try_and_claim(&mut self, key: SwitchboardKey, session_arc: SharedSession<S, U>, data_conn: u64) -> Result<(), SwitchboardError> {
        // Atomically insert the key and value into the switchboard hashmap
        match self.switchboard.entry(key) {
            Entry::Occupied(_) => Err(SwitchboardError::EntryNotAvailable),
            Entry::Vacant(entry) => {
                entry.insert(Reservation {
                    session: Arc::downgrade(&session_arc),
                    data_conn,
                });
                Ok(())
            }
        }
    }

    pub fn unregister_by_connection_pair(&mut self, connection: &SocketAddrPair) {
        let hash = connection.into();

        self.unregister_by_key(&hash)
    }

    pub fn unregister_by_key(&mut self, key: &SwitchboardKey) {
        if self.switchboard.remove(key).is_none() {
            slog::warn!(self.logger, "Entry already removed? key: {:?}", key);
        }
    }

    /// The session that reserved the port `connection` was made to, and the id of the data connection it
    /// reserved the port for.
    #[tracing_attributes::instrument]
    pub async fn get_session_by_connection_pair(&mut self, connection: &SocketAddrPair) -> Option<(SharedSession<S, U>, u64)> {
        let key: SwitchboardKey = connection.into();

        self.switchboard.get(&key).and_then(|entry| {
            let reservation = entry.value();
            reservation.session.upgrade().map(|session| (session, reservation.data_conn))
        })
    }

    /// Find the next available port within the specified range (inclusive of the upper limit).
    /// The reserved port is associated with the source ip of the client and the associated session, using a hashmap,
    /// for the session's data connection `data_conn`.
    ///
    //#[tracing_attributes::instrument]
    pub async fn reserve(&mut self, session_arc: SharedSession<S, U>, data_conn: u64) -> Result<u16, SwitchboardError> {
        let randomized_initial_port = {
            let mut data = [0; 4];
            getrandom::fill(&mut data).expect("Error generating random free port to reserve");
            u32::from_ne_bytes(data)
        };

        // Claims the next available listening port
        // The search starts at randomized_initial_port.
        // If a port is already claimed, the loop continues to the next port until an available port is found.
        // The function returns the first available port it finds or an error if no ports are available.
        let control_ip = {
            let session = session_arc.lock().await;
            let control_connection = session
                .control_connection
                .expect("BUG: reserve() called on a session with no control_connection details");
            control_connection.source.ip()
        };
        for port in ports_from(&self.port_range, randomized_initial_port) {
            slog::debug!(self.logger, "Trying if port {} is available", port);
            let key = SwitchboardKey::new(control_ip, port);

            match &self.try_and_claim(key.clone(), session_arc.clone(), data_conn).await {
                Ok(_) => {
                    // Remove and disassociate existing passive channels
                    let mut session = session_arc.lock().await;
                    if let Some(active_datachan_key) = &session.switchboard_active_datachan
                        && active_datachan_key != &key
                    {
                        slog::info!(self.logger, "Removing stale session data channel {:?}", &active_datachan_key);
                        self.unregister_by_key(active_datachan_key);
                    }

                    // Associate the new port with the session,
                    session.switchboard_active_datachan = Some(key);
                    return Ok(port);
                }
                Err(_) => {
                    slog::debug!(self.logger, "Port entry is occupied (key: {:?}), trying to find a vacant one", &key);
                    continue;
                }
            }
        }

        slog::warn!(self.logger, "Out of tries reserving next free port!");
        Err(SwitchboardError::MaxRetriesError)
    }
}

/// Every port of `range` once, starting at the one `offset` picks and wrapping around past the range's
/// last port. Counts in `u32`, so that a range ending at 65535 and a range of a single port work.
pub(crate) fn ports_from(range: &RangeInclusive<u16>, offset: u32) -> impl Iterator<Item = u16> + use<> {
    let start = u32::from(*range.start());
    // An empty range, its end below its start, has no port.
    let size = (u32::from(*range.end()) + 1).saturating_sub(start);
    (0..size).filter_map(move |i| {
        // `size` is at most 65536, so neither the sum nor `start` plus the remainder overflows.
        let port = start + (offset % size + i) % size;
        u16::try_from(port).ok()
    })
}

#[derive(Debug, Copy, Clone)]
pub(crate) struct SocketAddrPair {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[cfg(test)]
mod tests {
    use super::ports_from;

    #[test]
    fn a_single_port_range_gives_its_port() {
        for offset in [0, 1, 7, u32::MAX] {
            assert_eq!(ports_from(&(2121..=2121), offset).collect::<Vec<_>>(), vec![2121]);
        }
    }

    #[test]
    fn every_port_of_the_range_is_tried_once_the_last_one_included() {
        for offset in [0, 1, 2, 3, 4, 5, u32::MAX] {
            let mut ports: Vec<u16> = ports_from(&(2180..=2184), offset).collect();
            ports.sort_unstable();
            assert_eq!(ports, vec![2180, 2181, 2182, 2183, 2184], "offset {offset}");
        }
    }

    #[test]
    fn a_range_ending_at_the_last_port_wraps_without_overflowing() {
        let ports: Vec<u16> = ports_from(&(65534..=65535), 1).collect();
        assert_eq!(ports, vec![65535, 65534]);
        let all = ports_from(&(0..=u16::MAX), u32::MAX).count();
        assert_eq!(all, 65536);
    }
}
