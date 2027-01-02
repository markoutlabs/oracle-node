//! A node in the test's process, read by the SDK with no socket: one scripted
//! venue, one feed, and the local registry.

use std::sync::Arc;
use std::time::Duration;

use oracle_client::{Event, OracleClient, Status, Subscription, now_unix_nanos};
use oracle_ingest::testing::{Script, ScriptedConnector};
use oracle_node::config::{DEFAULT_TICK_MS, FeedSettings};
use oracle_node::embed::{
    BookFrames, EmbedConfig, EmbedError, LocalNode, MonotonicClock, local_registry,
};
use oracle_types::{Fixed, Symbol};
use oracle_wire::Signer;
use tokio_util::sync::CancellationToken;

const FEED: &str = "CRYPTO.BTC/USDT";
/// The longest wait for one frame.
const WAIT: Duration = Duration::from_secs(10);
/// A Binance spot `bookTicker` on the combined stream.
const QUOTE: &str = r#"{"stream":"btcusdt@bookTicker","data":{"u":1,"s":"BTCUSDT","b":"60000.00","B":"1.5","a":"60000.10","A":"2.0"}}"#;

fn btc() -> FeedSettings {
    let feed = serde_json::json!({
        "symbol": FEED,
        "min_sources": 1,
        "sources": [{ "venue": "binance", "market": "spot", "symbol": "BTCUSDT" }],
    });
    serde_json::from_value(feed).expect("a feed")
}

fn signer() -> Arc<Signer> {
    Arc::new(Signer::from_secret(&[0x51; 32].into()).expect("a key"))
}

/// One feed with its venue reports, signed by `signer`.
fn config(signer: &Arc<Signer>) -> EmbedConfig {
    EmbedConfig {
        feeds: vec![btc()],
        endpoints: Vec::new(),
        tick_interval_ms: DEFAULT_TICK_MS,
        signer: Arc::clone(signer),
        clock: MonotonicClock::new(),
        venue_reports: true,
        books: BookFrames::None,
        funding: false,
    }
}

/// A venue that sends [`QUOTE`] again and again.
fn quoting() -> ScriptedConnector {
    ScriptedConnector::repeating(
        Script::new()
            .pong_on_ping()
            .then_repeat(Script::new().text(QUOTE).delay(Duration::from_millis(50))),
    )
}

/// The SDK on the local registry of `signer`, for the prices and venue reports of [`FEED`].
fn client_of(signer: &Signer) -> OracleClient {
    let governance = Signer::from_secret(&[0x52; 32].into()).expect("a key");
    let registry = local_registry(signer.address(), &governance, 1, 0).expect("signs");
    let mut client = OracleClient::builder(registry)
        .quorum(1)
        .i_understand_this_provides_no_protection_against_a_bad_node()
        .build()
        .expect("one node, acknowledged");
    client
        .subscribe_local(Subscription {
            prices: &[FEED],
            venues: &[FEED],
            ..Subscription::default()
        })
        .expect("a valid symbol");
    client
}

/// A price between the bid and the ask of [`QUOTE`].
fn assert_inside_the_quote(price: Fixed) {
    let (bid, ask): (Fixed, Fixed) = (
        "60000.00".parse().expect("a bid"),
        "60000.10".parse().expect("an ask"),
    );
    assert!(bid < price && price < ask, "{price:?} is outside the quote");
}

#[tokio::test]
async fn a_local_node_signs_frames_that_the_sdk_accepts_with_no_socket() {
    let signer = signer();
    let mut node =
        LocalNode::start_with_connector(config(&signer), quoting(), CancellationToken::new())
            .expect("starts");
    let mut frames = node.take_frames().expect("the first call");
    assert!(node.take_frames().is_none());

    let mut client = client_of(&signer);

    let (mut price, mut venues) = (None, false);
    while price.is_none() || !venues {
        let frame = tokio::time::timeout(WAIT, frames.recv())
            .await
            .expect("a frame in time")
            .expect("the node runs");
        match client.ingest_event(&frame.encode_frame(), now_unix_nanos()) {
            Ok(Event::Price(resolved)) => price = Some(resolved),
            Ok(Event::Venues(_)) => venues = true,
            other => panic!("only prices and venue reports are asked for: {other:?}"),
        }
    }
    let price = price.expect("a price");
    let symbol: Symbol = FEED.parse().expect("a symbol");
    assert_eq!(price.symbol, Some(symbol));
    assert_eq!((price.status, price.nodes), (Status::Ok, 1), "{price:?}");
    assert_inside_the_quote(price.price.expect("a price"));
    assert!(
        node.health()
            .iter()
            .any(|health| health.counts().connects > 0)
    );
    assert_eq!(node.dropped_frames(), 0);
    // On another task, so the stop is proved `Send` as an app needs.
    tokio::spawn(node.stop()).await.expect("stops");
}

#[tokio::test]
async fn book_frames_for_a_feed_that_the_node_does_not_run_stop_the_start() {
    let other: Symbol = "CRYPTO.ETH/USDT".parse().expect("a symbol");
    let config = EmbedConfig {
        venue_reports: false,
        books: BookFrames::Only(vec![other]),
        ..config(&signer())
    };
    let connector = ScriptedConnector::repeating(Script::new().pong_on_ping());
    let started = LocalNode::start_with_connector(config, connector, CancellationToken::new());
    assert!(
        matches!(started, Err(EmbedError::UnknownBookFeed(symbol)) if symbol == other),
        "{:?}",
        started.err()
    );
}

/// The node signs nothing, and the SDK takes its values as it takes signed frames.
#[cfg(feature = "local-unsigned")]
#[tokio::test]
async fn an_unsigned_local_node_gives_values_that_the_sdk_accepts_with_no_signature() {
    use oracle_client::LocalFrame;

    let signer = signer();
    let mut node = LocalNode::start_unsigned_with_connector(
        config(&signer),
        quoting(),
        CancellationToken::new(),
    )
    .expect("starts");
    assert!(
        node.take_frames().is_none(),
        "an unsigned node signs no frame"
    );
    let mut frames = node.take_local_frames().expect("the first call");
    assert!(node.take_local_frames().is_none());

    let mut client = client_of(&signer);

    let (mut price, mut venues) = (None, false);
    while price.is_none() || !venues {
        let frame = tokio::time::timeout(WAIT, frames.recv())
            .await
            .expect("a value in time")
            .expect("the node runs");
        let author = match &frame {
            LocalFrame::Price(value) => value.signer(),
            LocalFrame::Venues(value) => value.signer(),
            other => panic!("only prices and venue reports are asked for: {other:?}"),
        };
        assert_eq!(author, signer.address());
        match client.ingest_local(frame, now_unix_nanos()) {
            Ok(Event::Price(resolved)) => price = Some(resolved),
            Ok(Event::Venues(_)) => venues = true,
            other => panic!("a price or a venue report: {other:?}"),
        }
    }
    let price = price.expect("a price");
    assert_eq!((price.status, price.nodes), (Status::Ok, 1), "{price:?}");
    assert_inside_the_quote(price.price.expect("a price"));
    assert_eq!(client.stats().untrusted, 0);
    assert_eq!(node.dropped_frames(), 0);
    tokio::spawn(node.stop()).await.expect("stops");
}

/// A node that signs keeps its frames, and has no unsigned values.
#[cfg(feature = "local-unsigned")]
#[tokio::test]
async fn a_signed_local_node_has_no_unsigned_values() {
    let config = EmbedConfig {
        venue_reports: false,
        ..config(&signer())
    };
    let connector = ScriptedConnector::repeating(Script::new().pong_on_ping());
    let mut node = LocalNode::start_with_connector(config, connector, CancellationToken::new())
        .expect("starts");
    assert!(node.take_local_frames().is_none());
    assert!(node.take_frames().is_some());
    node.stop().await;
}
