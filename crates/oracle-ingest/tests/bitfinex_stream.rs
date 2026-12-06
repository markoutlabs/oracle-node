//! Bitfinex through its `venues` public stream: the observations and the errors that the node
//! gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed payloads; an out-of-range index is a failing test"
)]

use markout_venue_bitfinex::public_stream::{BOOK_RULE, Bitfinex, recordings};
use oracle_ingest::DecodeError;
use oracle_ingest::testing::{Feed, fixed, instrument, of};
use oracle_types::{Fixed, MarketKind, NANOS_PER_SEC, ObsKind, OpenInterestUnit, Venue};

fn spot(depth: bool) -> Feed {
    let spec = instrument("tBTCUSD", MarketKind::Spot);
    let spec = if depth { spec.with_depth() } else { spec };
    Feed::stream::<Bitfinex>(Venue::Bitfinex, MarketKind::Spot, &[spec])
}

fn perp(symbol: &str, depth: bool) -> Feed {
    let spec = instrument(symbol, MarketKind::LinearPerp);
    let spec = if depth { spec.with_depth() } else { spec };
    Feed::stream::<Bitfinex>(Venue::Bitfinex, MarketKind::LinearPerp, &[spec])
}

/// Book channel 5 of `tBTCUSD`, opened by its subscribe reply.
const BOOK_5: &str =
    r#"{"event":"subscribed","channel":"book","chanId":5,"symbol":"tBTCUSD","prec":"P0"}"#;

#[test]
fn a_recorded_spot_session_gives_trades_and_a_book_with_its_quote() {
    let all = spot(true).replay(recordings::SESSION.lines());
    assert!(!of(&all, "tBTCUSD", ObsKind::Trade).is_empty());
    assert!(
        of(&all, "tBTCUSD", ObsKind::BookTop).is_empty(),
        "no ticker quote"
    );
    let depth = *of(&all, "tBTCUSD", ObsKind::Depth).last().expect("a book");
    let book = depth.book.as_deref().expect("levels");
    assert!(book.bids[0].price < book.asks[0].price);
    assert!(book.bids.iter().all(|level| level.qty.is_positive()));
    assert_eq!(depth.bid, Some(book.bids[0].price));
    assert_eq!(depth.ask, Some(book.asks[0].price));
}

/// A market without depth still takes its quote from the book.
#[test]
fn a_market_without_depth_gets_its_quote_from_the_book() {
    let all = spot(false).replay(recordings::SESSION.lines());
    assert!(of(&all, "tBTCUSD", ObsKind::Depth).is_empty());
    let top = *of(&all, "tBTCUSD", ObsKind::BookTop)
        .last()
        .expect("a quote");
    assert!(top.bid < top.ask);
    assert!(top.book.is_none());
}

#[test]
fn a_perpetual_status_gives_mark_index_and_eight_hour_funding() {
    let eight_hours_ns = 8 * 3_600 * NANOS_PER_SEC;
    let all = perp("tBTCF0:USTF0", false).replay(recordings::SESSION.lines());
    let first = |kind| {
        *of(&all, "tBTCF0:USTF0", kind)
            .first()
            .expect("one of each kind")
    };
    assert_eq!(first(ObsKind::MarkPrice).price, fixed("80543.2212"));
    assert_eq!(first(ObsKind::IndexPrice).price, fixed("80556"));
    let funding = first(ObsKind::Funding);
    // Accrued 0.00027518 sits inside the 0.0005 band: nothing would be paid now.
    assert_eq!(funding.price, Fixed::ZERO);
    let info = funding.funding.as_deref().expect("info");
    assert_eq!(info.interval_ns, Some(eight_hours_ns));
    assert_eq!(info.next_funding_time_ns, Some(1_792_944_000_000_000_000));
    // The rate set at 08:00 UTC, eight hours before the next event.
    assert_eq!(
        info.settled,
        Some((fixed("0.00010401"), 1_792_915_200_000_000_000))
    );
    assert_eq!(
        info.open_interest,
        Some((fixed("9254.55332705"), OpenInterestUnit::Base))
    );
    // The spot channels of the session are not this map's.
    assert!(all.iter().all(|o| o.instrument.symbol.contains("F0")));
}

/// The status repeats each second: its funding goes out again only when the rate or the
/// open interest changed.
#[test]
fn a_repeated_status_sends_its_funding_once() {
    let all = perp("tBTCF0:USTF0", false).replay(recordings::SESSION.lines());
    let rates: Vec<Fixed> = of(&all, "tBTCF0:USTF0", ObsKind::Funding)
        .iter()
        .map(|funding| funding.price)
        .collect();
    assert_eq!(rates, [Fixed::ZERO]);
    assert_eq!(of(&all, "tBTCF0:USTF0", ObsKind::MarkPrice).len(), 5);
}

/// Levels below the 25 that a checksum covers are not proved, so a depth observation must
/// not show them.
#[test]
fn a_depth_observation_shows_only_the_levels_a_checksum_covers() {
    let level = |price: usize, amount: &str| format!("[{price},1,{amount}]");
    let bids = (1..=30).map(|n| level(1_000 - n, "1"));
    let asks = (1..=30).map(|n| level(1_000 + n, "-1"));
    let snapshot = format!("[5,[{}]]", bids.chain(asks).collect::<Vec<_>>().join(","));
    let all = spot(true).replay([BOOK_5, snapshot.as_str()]);
    let book = all.last().and_then(|o| o.book.as_deref()).expect("a book");
    assert_eq!(
        (book.bids.len(), book.asks.len()),
        (BOOK_RULE.shown, BOOK_RULE.shown)
    );
    assert_eq!(BOOK_RULE.shown, 25);
    assert_eq!(book.bids[0].price, fixed("999"));
}

#[test]
fn a_book_update_with_a_count_of_zero_removes_the_level() {
    let snapshot = "[5,[[100,1,2],[99,1,3],[101,1,-1],[102,2,-4]]]";
    let all = spot(true).replay([BOOK_5, snapshot, "[5,[100,0,1]]", "[5,[101,0,-1]]"]);
    let book = all.last().and_then(|o| o.book.as_deref()).expect("a book");
    assert_eq!(book.bids[0].price, fixed("99"));
    assert_eq!(book.asks[0].price, fixed("102"));
    assert_eq!(book.asks[0].qty, fixed("4"));
}

#[test]
fn events_heartbeats_and_unknown_channels_are_benign_and_errors_are_not() {
    let mut spot = spot(true);
    for control in [
        r#"{"event":"info","version":2,"serverId":"x","platform":{"status":1}}"#,
        r#"{"event":"pong","cid":1,"ts":1792928908844}"#,
        r#"{"event":"subscribed","channel":"ticker","chanId":7,"symbol":"tBTCUSD","pair":"BTCUSD"}"#,
        r#"[7,"hb"]"#,
        r#"[8,[1,2,3,4]]"#,
    ] {
        let error = spot.refused(control);
        assert!(error.is_benign(), "got {error:?} for {control}");
    }
    let limit = r#"{"event":"error","msg":"subscribe: limit","code":10305}"#;
    assert!(!spot.refused(limit).is_benign());
    let restart = r#"{"event":"info","code":20051,"msg":"Stopping. Please try to reconnect"}"#;
    assert!(matches!(spot.refused(restart), DecodeError::Resync(_)));
}

/// A channel of a market that the connection does not track is an unknown instrument, even
/// its heartbeat.
#[test]
fn a_channel_of_an_untracked_market_is_unknown() {
    let mut spot = spot(true);
    let _ = spot.refused(
        r#"{"event":"subscribed","channel":"book","chanId":9,"symbol":"tETHUSD","prec":"P0"}"#,
    );
    for frame in [
        r#"[9,"hb"]"#,
        "[9,[[100,1,2]]]",
        r#"[9,"cs",1]"#,
        r#"[9,["x"]]"#,
    ] {
        assert_eq!(
            spot.refused(frame),
            DecodeError::UnknownInstrument("tETHUSD".to_owned()),
            "{frame}"
        );
    }
}

/// The checksum takes the amount as sent, in exponent form too, and a shorter side adds
/// nothing past its end. The value is Python's `zlib.crc32(b"100:2:101:-1e-8:99:3:102:-4")`
/// as a signed integer.
#[test]
fn the_checksum_takes_the_text_as_sent() {
    let mut spot = spot(true);
    let _ = spot.replay([BOOK_5, "[5,[[100,1,2],[99,1,3],[101,1,-1e-8],[102,1,-4]]]"]);
    assert_eq!(spot.refused(r#"[5,"cs",524973713]"#), DecodeError::Control);
    assert!(matches!(
        spot.refused(r#"[5,"cs",524973714]"#),
        DecodeError::Resync(_)
    ));
}
