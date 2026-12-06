//! Kraken Futures through its `venues` public stream: the observations and the errors that
//! the node gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixtures are fixed-shape; an out-of-range index is a failing test, \
              which is exactly what should happen if decoding changed"
)]

use markout_venue_kraken_futures::public_stream::KrakenFutures;
use oracle_ingest::DecodeError;
use oracle_ingest::testing::{Feed, fixed, instrument, kinds};
use oracle_types::{MarketKind, ObsKind, Venue};

fn ticker() -> Feed {
    let perp = instrument("PF_XBTUSD", MarketKind::LinearPerp);
    Feed::stream::<KrakenFutures>(Venue::Kraken, MarketKind::LinearPerp, &[perp])
}

/// The shape Kraken documents, bare numbers and all.
const TICKER: &str = r#"{"time":1676393235406,"product_id":"PF_XBTUSD",
    "funding_rate":-6.2604214e-11,"funding_rate_prediction":-3.65989977e-10,
    "relative_funding_rate":-0.000001380384722222,
    "relative_funding_rate_prediction":-8.047629166667e-6,
    "next_funding_rate_time":1676394000000,"feed":"ticker","bid":21978.5,"ask":21987.0,
    "bid_size":2536.0,"ask_size":13948.0,"volume":31403908.0,"dtm":0,"leverage":"50x",
    "index":21984.54,"premium":-0.0,"last":21983.5,"change":1.99,"suspended":false,
    "tag":"perpetual","pair":"XBT:USD","openInterest":30072580.0,
    "markPrice":21979.68641534714,"maturityTime":0,"post_only":false,
    "volumeQuote":31403908.0,"open":21968.5,"high":22123.0,"low":21456.0}"#;

#[test]
fn a_ticker_yields_book_trade_mark_index_and_funding() {
    let observations = ticker().decoded(TICKER);
    assert_eq!(
        kinds(&observations),
        [
            ObsKind::BookTop,
            ObsKind::Trade,
            ObsKind::MarkPrice,
            ObsKind::IndexPrice,
            ObsKind::Funding,
        ]
    );
    assert_eq!(observations[0].bid, Some(fixed("21978.5")));
    assert_eq!(observations[0].ask, Some(fixed("21987")));
    assert_eq!(
        observations[0].price,
        fixed("21982.75"),
        "the mid of the two sides"
    );
    assert_eq!(observations[1].price, fixed("21983.5"));
    assert_eq!(observations[3].price, fixed("21984.54"));
}

/// The reason every field is read from its literal: a double would round the
/// mark price's last digits away.
#[test]
fn bare_json_numbers_keep_every_digit() {
    let observations = ticker().decoded(TICKER);
    assert_eq!(
        observations[2].price,
        fixed("21979.68641534714"),
        "the mark price must survive with every digit the venue sent"
    );
}

/// `relative_funding_rate` is the fraction; `funding_rate` is an absolute
/// figure in price units. Picking the wrong one would put a number three
/// orders of magnitude off into a funding feed.
#[test]
fn funding_uses_the_relative_rate_not_the_absolute_one() {
    let observations = ticker().decoded(TICKER);
    assert_eq!(observations[4].price, fixed("-0.000001380384722222"));
}

#[test]
fn the_timestamp_is_read_as_milliseconds() {
    let observations = ticker().decoded(TICKER);
    assert_eq!(
        observations[0].exchange_time_ns,
        Some(1_676_393_235_406_000_000)
    );
}

#[test]
fn a_suspended_contract_publishes_nothing() {
    let suspended = TICKER.replace(r#""suspended":false"#, r#""suspended":true"#);
    // A market nobody can trade must not reach the aggregator.
    let error = ticker().refused(suspended);
    assert!(matches!(error, DecodeError::Suspended(_)), "got {error:?}");
}

#[test]
fn event_frames_and_heartbeats_are_benign() {
    let mut ticker = ticker();
    for control in [
        r#"{"event":"info","version":1}"#,
        r#"{"event":"subscribed","feed":"ticker","product_ids":["PF_XBTUSD"]}"#,
        r#"{"event":"alert","message":"some notice"}"#,
        r#"{"feed":"heartbeat","time":1676393235406}"#,
    ] {
        let error = ticker.refused(control);
        assert!(error.is_benign(), "got {error:?} for {control}");
    }
}

#[test]
fn untracked_products_are_benign() {
    let other = TICKER.replace("PF_XBTUSD", "PF_ETHUSD");
    assert!(ticker().refused(other).is_benign());
}

/// Kraken sends every field on every update, but a partial frame must still
/// yield what it does carry rather than nothing.
#[test]
fn a_ticker_without_its_book_halts_the_quote_and_keeps_the_mark() {
    let partial = r#"{"feed":"ticker","product_id":"PF_XBTUSD","markPrice":21979.5}"#;
    let (observations, halted) = ticker().halted(partial);
    assert_eq!(kinds(&observations), [ObsKind::MarkPrice]);
    assert_eq!(halted, ["PF_XBTUSD"]);
}
