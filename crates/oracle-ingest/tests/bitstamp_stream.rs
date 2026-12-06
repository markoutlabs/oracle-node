//! Bitstamp through its `venues` public stream: the observations and the errors that the node
//! gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed-shape fixtures; an out-of-range index is a failing test"
)]

use markout_venue_bitstamp::public_stream::{Bitstamp, recordings};
use oracle_ingest::DecodeError;
use oracle_ingest::book::DEPTH_LEVELS;
use oracle_ingest::testing::{Feed, Replayed, fixed, instrument, of};
use oracle_types::{MarketKind, ObsKind, Venue};

/// 2026-10-26, before every recording: a time read in seconds would be far below it.
const IN_2026_NS: u64 = 1_793_000_000_000_000_000;

/// BTC with or without its book, and the USDT peg's top.
fn bitstamp(depth: bool) -> Feed {
    let btc = instrument("btcusd", MarketKind::Spot);
    let pairs = [
        if depth { btc.with_depth() } else { btc },
        instrument("usdtusd", MarketKind::Spot),
    ];
    Feed::stream::<Bitstamp>(Venue::Bitstamp, MarketKind::Spot, &pairs)
}

#[test]
fn a_session_gives_books_and_trades() {
    let Replayed {
        observations: all,
        errors,
    } = bitstamp(true).replay_all(recordings::SPOT.lines());
    let [refused] = errors.as_slice() else {
        panic!("only the refused channel is an error: {errors:?}");
    };
    assert!(refused.to_string().contains("Invalid channel"), "{refused}");

    let depth = *of(&all, "btcusd", ObsKind::Depth).last().expect("a book");
    let book = depth.book.as_deref().expect("levels");
    assert_eq!(book.bids.len(), DEPTH_LEVELS);
    assert_eq!(depth.bid, Some(book.bids[0].price));
    // A time in 2026: the microseconds were read, not the seconds.
    assert!(depth.exchange_time_ns.is_some_and(|ns| ns > IN_2026_NS));

    // The USDT book wants no depth, so it gives only its top.
    let peg = of(&all, "usdtusd", ObsKind::BookTop);
    assert!(of(&all, "usdtusd", ObsKind::Depth).is_empty());
    assert!(peg[0].bid < peg[0].ask);
    assert!(peg[0].price > fixed("0.99"));

    let trades = of(&all, "btcusd", ObsKind::Trade);
    assert_eq!(trades.len(), 3);
    assert!(trades.iter().all(|o| o.exchange_time_ns.is_some()));
}

#[test]
fn a_market_without_depth_gives_its_top() {
    let all = bitstamp(false)
        .replay_all(recordings::SPOT.lines())
        .observations;
    assert!(all.iter().all(|o| o.kind != ObsKind::Depth));
    assert!(!of(&all, "btcusd", ObsKind::BookTop).is_empty());
}

#[test]
fn control_events_are_benign_and_a_reconnect_ends_the_connection() {
    let mut feed = bitstamp(true);
    assert!(
        feed.refused(r#"{"event":"bts:heartbeat","channel":"","data":{"status":"success"}}"#)
            .is_benign()
    );
    assert!(matches!(
        feed.refused(r#"{"event":"bts:request_reconnect","channel":"","data":""}"#),
        DecodeError::Resync(_)
    ));
    let untracked =
        r#"{"event":"data","channel":"order_book_ethusd","data":{"bids":[],"asks":[]}}"#;
    assert!(feed.refused(untracked).is_benign());
}
