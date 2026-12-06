//! OKX through its `venues` public stream: the observations and the errors that the node
//! gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed payloads; an out-of-range index is a failing test"
)]

use markout_venue_okx::public_stream::Okx;
use oracle_ingest::DecodeError;
use oracle_ingest::clock::millis_to_nanos;
use oracle_ingest::testing::{Feed, fixed, instrument, kinds};
use oracle_types::{MarketKind, ObsKind, OpenInterestUnit, Venue};

fn okx(market: MarketKind, inst_id: &str) -> Feed {
    Feed::stream::<Okx>(Venue::Okx, market, &[instrument(inst_id, market)])
}

fn spot() -> Feed {
    okx(MarketKind::Spot, "BTC-USDT")
}

fn swap() -> Feed {
    okx(MarketKind::LinearPerp, "BTC-USDT-SWAP")
}

const BBO: &str = r#"{"arg":{"channel":"bbo-tbt","instId":"BTC-USDT"},
    "data":[{"asks":[["64313.0","0.25","0","3"]],"bids":[["64312.0","0.50","0","5"]],
    "ts":"1754582400123"}]}"#;

const TRADES: &str = r#"{"arg":{"channel":"trades","instId":"BTC-USDT"},
    "data":[{"instId":"BTC-USDT","tradeId":"130639474","px":"64312.1","sz":"0.12",
    "side":"buy","ts":"1754582400100"}]}"#;

const MARK: &str = r#"{"arg":{"channel":"mark-price","instId":"BTC-USDT-SWAP"},
    "data":[{"instType":"SWAP","instId":"BTC-USDT-SWAP","markPx":"64315.0",
    "ts":"1754582400123"}]}"#;

const FUNDING: &str = r#"{"arg":{"channel":"funding-rate","instId":"BTC-USDT-SWAP"},
    "data":[{"instId":"BTC-USDT-SWAP","fundingRate":"-0.000125",
    "nextFundingRate":"0.0001","ts":"1754582400123"}]}"#;

const OPEN_INTEREST: &str = r#"{"arg":{"channel":"open-interest","instId":"BTC-USDT-SWAP"},
    "data":[{"instId":"BTC-USDT-SWAP","instType":"SWAP","oi":"3048419.34","oiCcy":"30484.1934",
    "oiUsd":"2455651150.9","ts":"1754582400456"}]}"#;

#[test]
fn a_bbo_yields_a_two_sided_quote() {
    let quote = &spot().decoded(BBO)[0];
    assert_eq!(quote.kind, ObsKind::BookTop);
    assert_eq!(quote.bid, Some(fixed("64312")));
    assert_eq!(quote.ask, Some(fixed("64313")));
    assert_eq!(quote.bid_qty, Some(fixed("0.5")));
    assert_eq!(quote.price, fixed("64312.5"));
    assert_eq!(
        quote.exchange_time_ns,
        Some(millis_to_nanos(1_754_582_400_123))
    );
}

#[test]
fn a_trade_decodes() {
    let trade = &spot().decoded(TRADES)[0];
    assert_eq!(trade.kind, ObsKind::Trade);
    assert_eq!(trade.price, fixed("64312.1"));
}

#[test]
fn mark_price_and_funding_decode() {
    let mark = &swap().decoded(MARK)[0];
    assert_eq!(
        (mark.kind, mark.price),
        (ObsKind::MarkPrice, fixed("64315"))
    );
    let funding = &swap().decoded(FUNDING)[0];
    assert_eq!(
        (funding.kind, funding.price),
        (ObsKind::Funding, fixed("-0.000125"))
    );
}

#[test]
fn the_text_pong_is_benign() {
    assert_eq!(spot().refused("pong"), DecodeError::Control);
}

#[test]
fn subscription_events_are_benign() {
    let event = r#"{"event":"subscribe","arg":{"channel":"bbo-tbt","instId":"BTC-USDT"},
        "connId":"abc"}"#;
    assert!(spot().refused(event).is_benign());
}

/// The last two-sided quote must stop counting.
#[test]
fn a_one_sided_top_of_book_halts_the_quote() {
    let one_sided = r#"{"arg":{"channel":"bbo-tbt","instId":"BTC-USDT"},
        "data":[{"asks":[["64313.0","0.25","0","3"]],"bids":[],"ts":"1"}]}"#;
    assert!(matches!(spot().refused(one_sided), DecodeError::Halted(_)));
}

/// The rate and the open interest come on two channels; each funding update carries the last
/// of both.
#[test]
fn the_open_interest_joins_the_funding_update() {
    let mut swap = swap();
    let base = |coins| Some((fixed(coins), OpenInterestUnit::Base));
    assert!(
        swap.refused(OPEN_INTEREST).is_benign(),
        "before the first rate, the open interest only waits"
    );

    let funding = swap.decoded(FUNDING);
    let info = funding[0].funding.as_deref().expect("funding info");
    assert_eq!(info.open_interest, base("30484.1934"));
    assert_eq!(info.predicted, Some(fixed("0.0001")));

    let later = swap.decoded(OPEN_INTEREST.replace("30484.1934", "30500"));
    assert_eq!(kinds(&later), [ObsKind::Funding]);
    assert_eq!(later[0].price, fixed("-0.000125"));
    let info = later[0].funding.as_deref().expect("funding info");
    assert_eq!(info.open_interest, base("30500"));
    assert_eq!(
        info.predicted,
        Some(fixed("0.0001")),
        "the rate's fields stay"
    );
}

/// A snapshot of a small book with `checksum`.
fn checked_snapshot(checksum: i64) -> String {
    format!(
        r#"{{"arg":{{"channel":"books","instId":"BTC-USDT"}},"action":"snapshot","data":[{{
        "asks":[["101","3","0","1"]],"bids":[["100.5","1","0","1"],["100","2","0","1"]],
        "ts":"1","checksum":{checksum},"seqId":10,"prevSeqId":-1}}]}}"#
    )
}

/// The text is `100.5:1:101:3:100:2`, bid then ask by level. Python's `zlib.crc32` of it is
/// 3539187920, which is -755779376 as a signed number.
#[test]
fn a_non_zero_checksum_is_checked_against_the_book() {
    const CHECKSUM: i64 = -755_779_376;
    let book = instrument("BTC-USDT", MarketKind::Spot).with_depth();
    let mut feed = Feed::stream::<Okx>(Venue::Okx, MarketKind::Spot, &[book]);
    assert_eq!(feed.decoded(checked_snapshot(CHECKSUM)).len(), 1);
    let error = feed.refused(checked_snapshot(CHECKSUM + 1));
    assert!(matches!(error, DecodeError::Resync(_)), "{error:?}");
}
