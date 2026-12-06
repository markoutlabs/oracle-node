//! A generic adapter for the venues that subscribe over the socket.
//!
//! Binance puts its subscription in the URL and needs none of this. Every other
//! venue in scope connects, sends a subscribe frame, and needs an
//! application-level keepalive — so one adapter parameterised by those three
//! things covers all of them, and each venue module supplies only its naming and
//! its decoder.

use std::time::Duration;

use oracle_types::{InstrumentId, MarketKind, ObsKind, Observation, Venue};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::book::Books;
use crate::clock::MonotonicClock;
use crate::session::{MessageHandler, Session, SessionConfig, SessionStats};
use crate::{
    Connector, DecodeError, ExchangeAdapter, IngestError, IngestEvent, InstrumentMap,
    InstrumentSpec, StreamId, VenueHealth,
};

/// How one venue's connection is built and decoded.
#[derive(Clone)]
pub struct VenueSpec {
    /// The venue.
    pub venue: Venue,
    /// Which market this connection serves.
    pub market: MarketKind,
    /// The endpoint.
    pub url: String,
    /// Frames sent immediately after connecting, in order.
    pub subscribe: Vec<String>,
    /// Application keepalive: how often, and what to send.
    pub keepalive: Option<(Duration, String)>,
    /// Reconnect if nothing arrives for this long.
    pub idle_timeout: Duration,
    /// Reconnect when one instrument falls silent for this long; see
    /// [`SessionConfig::resubscribe_after`](crate::SessionConfig::resubscribe_after).
    pub resubscribe_after: Option<Duration>,
    /// Recycle the connection at this age.
    pub max_session: Duration,
    /// How to decode this connection's payloads.
    ///
    /// Per connection rather than per venue: one exchange can speak entirely
    /// different protocols on different markets. Kraken's v2 spot feed and
    /// Kraken Futures share a venue and a brand and nothing else — different
    /// host, different envelope, different field names.
    pub decode: Decoder,
}

/// Decodes one venue's payloads.
pub type DecodeFn =
    fn(&[u8], &InstrumentMap, &mut Books, u64, &mut Vec<Observation>) -> Result<(), DecodeError>;

/// How a connection decodes, while the venues move to their `venues` crates one at a time.
#[derive(Clone, Copy)]
pub enum Decoder {
    /// A decoder of this crate.
    Venue(DecodeFn),
    /// A venue's public stream, as [`StreamHandler::boxed`](super::StreamHandler::boxed) gives it.
    Stream(fn(InstrumentMap) -> Box<dyn MessageHandler>),
}

impl Decoder {
    /// The handler of one connection.
    #[must_use]
    pub fn handler(self, map: InstrumentMap) -> Box<dyn MessageHandler> {
        match self {
            Self::Venue(decode) => Box::new(VenueHandler::new(map, decode)),
            Self::Stream(handler) => handler(map),
        }
    }
}

impl MessageHandler for Box<dyn MessageHandler> {
    fn on_payload(
        &mut self,
        payload: &[u8],
        local_recv_ns: u64,
        out: &mut Vec<Observation>,
    ) -> Result<(), DecodeError> {
        (**self).on_payload(payload, local_recv_ns, out)
    }

    fn on_connect(&mut self) {
        (**self).on_connect();
    }

    fn subscribed(&self) -> Vec<(InstrumentId, Option<ObsKind>)> {
        (**self).subscribed()
    }
}

/// A handler that dispatches to a venue's decode function, and keeps the
/// connection's local books.
pub struct VenueHandler {
    map: InstrumentMap,
    decode: DecodeFn,
    books: Books,
}

impl VenueHandler {
    /// Builds a handler.
    #[must_use]
    pub fn new(map: InstrumentMap, decode: DecodeFn) -> Self {
        Self {
            map,
            decode,
            books: Books::default(),
        }
    }
}

impl MessageHandler for VenueHandler {
    fn on_payload(
        &mut self,
        payload: &[u8],
        local_recv_ns: u64,
        out: &mut Vec<Observation>,
    ) -> Result<(), DecodeError> {
        (self.decode)(payload, &self.map, &mut self.books, local_recv_ns, out)
    }

    fn on_connect(&mut self) {
        self.books.clear();
    }

    /// The node gives each connection only the instruments it subscribes to.
    fn subscribed(&self) -> Vec<(InstrumentId, Option<ObsKind>)> {
        self.map
            .entries()
            .flat_map(|entry| {
                super::moving_kinds(self.map.venue(), entry)
                    .into_iter()
                    .map(|kind| (entry.instrument.clone(), Some(kind)))
            })
            .collect()
    }
}

/// A venue adapter built from one [`VenueSpec`] for each connection.
pub struct VenueAdapter<C> {
    specs: Vec<(VenueSpec, InstrumentMap, VenueHealth)>,
    connector: C,
    label: String,
    venue: Venue,
    clock: MonotonicClock,
}

impl<C: Connector + Clone + 'static> VenueAdapter<C> {
    /// Builds an adapter from one connection spec per market.
    ///
    /// # Errors
    ///
    /// Returns [`IngestError::NoInstruments`] if nothing is configured.
    pub fn new(
        venue: Venue,
        connections: Vec<(VenueSpec, Vec<InstrumentSpec>)>,
        connector: C,
    ) -> Result<Self, IngestError> {
        if connections
            .iter()
            .all(|(_, instruments)| instruments.is_empty())
        {
            return Err(IngestError::NoInstruments { venue });
        }
        let mut specs = Vec::with_capacity(connections.len());
        for (spec, instruments) in connections {
            if instruments.is_empty() {
                continue;
            }
            // Validated here so a typo fails at startup rather than silently
            // dropping a feed at runtime.
            let map = InstrumentMap::new(venue, spec.market, &instruments)?;
            let health = VenueHealth::new(StreamId::new(venue, spec.market), spec.url.clone());
            specs.push((spec, map, health));
        }
        Ok(Self {
            clock: MonotonicClock::new(),
            specs,
            connector,
            label: venue.as_str().to_owned(),
            venue,
        })
    }

    /// Stamps observations with `clock` instead of real time.
    ///
    /// For replay, where receipt times come from the recording.
    #[must_use]
    pub fn with_clock(mut self, clock: MonotonicClock) -> Self {
        self.clock = clock;
        self
    }

    /// Returns the session configuration this adapter will run.
    #[must_use]
    pub fn plan(&self) -> Vec<SessionConfig> {
        self.specs
            .iter()
            .map(|(spec, _, _)| session_config(spec, self.venue))
            .collect()
    }
}

fn session_config(spec: &VenueSpec, venue: Venue) -> SessionConfig {
    let mut config = SessionConfig::new(StreamId::new(venue, spec.market), spec.url.clone());
    config.subscribe = spec.subscribe.clone();
    config.keepalive = spec.keepalive.clone();
    config.idle_timeout = spec.idle_timeout;
    config.resubscribe_after = spec.resubscribe_after;
    config.max_session = spec.max_session;
    config
}

#[async_trait::async_trait]
impl<C: Connector + Clone + 'static> ExchangeAdapter for VenueAdapter<C> {
    fn venue(&self) -> Venue {
        self.venue
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn health(&self) -> Vec<VenueHealth> {
        self.specs
            .iter()
            .map(|(_, _, health)| health.clone())
            .collect()
    }

    async fn run(
        self: Box<Self>,
        out: mpsc::Sender<IngestEvent>,
        shutdown: CancellationToken,
    ) -> Result<(), IngestError> {
        let mut sessions = Vec::with_capacity(self.specs.len());
        for (spec, map, health) in &self.specs {
            let session = Session::new(
                session_config(spec, self.venue),
                self.connector.clone(),
                spec.decode.handler(map.clone()),
                self.clock.clone(),
            )
            .with_health(health.clone());
            sessions.push(session.run(out.clone(), shutdown.clone()));
        }
        let results: Vec<Result<SessionStats, IngestError>> =
            futures_util::future::join_all(sessions).await;
        for result in results {
            result?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Script, ScriptedConnector, instrument, run_adapter_until_connected};

    /// Each connection closes at once, so the adapter reconnects at its backoff.
    fn closing() -> ScriptedConnector {
        ScriptedConnector::repeating(Script::new().close())
    }

    fn spec(market: MarketKind, url: &str) -> VenueSpec {
        VenueSpec {
            venue: Venue::Bybit,
            market,
            url: url.to_owned(),
            subscribe: vec![r#"{"op":"subscribe"}"#.to_owned()],
            keepalive: Some((Duration::from_secs(20), r#"{"op":"ping"}"#.to_owned())),
            idle_timeout: Duration::from_secs(30),
            resubscribe_after: None,
            max_session: Duration::from_secs(3_600),
            decode: Decoder::Venue(decode),
        }
    }

    fn btc(market: MarketKind) -> Vec<InstrumentSpec> {
        vec![instrument("BTCUSDT", market)]
    }

    fn decode(
        _payload: &[u8],
        _map: &InstrumentMap,
        _books: &mut Books,
        _now: u64,
        _out: &mut Vec<Observation>,
    ) -> Result<(), DecodeError> {
        Err(DecodeError::Control)
    }

    /// A spot and a linear connection, each with BTCUSDT.
    fn two_markets(connector: ScriptedConnector) -> VenueAdapter<ScriptedConnector> {
        VenueAdapter::new(
            Venue::Bybit,
            vec![
                (spec(MarketKind::Spot, "wss://spot"), btc(MarketKind::Spot)),
                (
                    spec(MarketKind::LinearPerp, "wss://linear"),
                    btc(MarketKind::LinearPerp),
                ),
            ],
            connector,
        )
        .expect("valid")
    }

    #[test]
    fn an_empty_configuration_is_refused() {
        let result = VenueAdapter::new(
            Venue::Bybit,
            vec![(spec(MarketKind::Spot, "wss://x"), vec![])],
            closing(),
        );
        assert!(matches!(result, Err(IngestError::NoInstruments { .. })));
    }

    #[test]
    fn each_market_becomes_its_own_connection() {
        let plan = two_markets(closing()).plan();
        let urls: Vec<&str> = plan.iter().map(|config| config.url.as_str()).collect();
        assert_eq!(urls, ["wss://spot", "wss://linear"]);
        assert!(
            plan.first()
                .is_some_and(|config| config.keepalive.is_some()),
            "these venues need an app keepalive"
        );
    }

    #[test]
    fn a_market_with_no_instruments_opens_no_connection() {
        let adapter = VenueAdapter::new(
            Venue::Bybit,
            vec![
                (spec(MarketKind::Spot, "wss://spot"), btc(MarketKind::Spot)),
                (spec(MarketKind::LinearPerp, "wss://linear"), vec![]),
            ],
            closing(),
        )
        .expect("valid");
        assert_eq!(adapter.plan().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn run_opens_every_configured_connection() {
        let connector = closing();
        run_adapter_until_connected(Box::new(two_markets(connector.clone())), 2).await;
        assert!(connector.urls().iter().any(|url| url == "wss://spot"));
        assert!(connector.urls().iter().any(|url| url == "wss://linear"));
    }
}
