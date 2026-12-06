//! Shared machinery for the venues that subscribe over the socket.
//!
//! Binance encodes its subscription in the URL. Every other venue in scope sends
//! a subscribe frame after connecting and needs an application-level keepalive —
//! a WebSocket ping is not enough, and they drop connections that only answer
//! protocol pings.
//!
//! What actually differs per venue is small: how to name a subscription, what
//! keepalive to send, and how to decode a payload. Everything else — connect,
//! reconnect, backoff, staleness, invalidation — is [`crate::Session`].
//!
//! Toobit has no socket: [`toobit_connect`] reads its books over REST, and the
//! same session runs on those reads.

pub mod adapter;
#[cfg(test)]
mod conformance;
pub mod kucoin;
pub mod kucoin_connect;
pub mod mexc;
pub mod mexc_connect;
pub mod rest_frames;
pub mod stream;
pub mod toobit;
pub mod toobit_connect;

pub use adapter::{DecodeFn, Decoder, VenueAdapter, VenueHandler, VenueSpec};
pub use stream::{StreamHandler, stream_specs};

use std::sync::Arc;

use oracle_types::{
    Fixed, FundingBasis, FundingInfo, ObsKind, Observation, OpenInterestUnit, Venue,
};

use crate::DecodeError;
use crate::book::LastFunding;
use crate::instrument::InstrumentEntry;

/// The moving values that a venue's subscription gives one instrument, for the
/// silence check. It follows each venue's `subscribe_frames`.
pub(crate) fn moving_kinds(venue: Venue, entry: &InstrumentEntry) -> Vec<ObsKind> {
    let perp = entry.instrument.market.is_perp();
    // Some venues send the top of every market and the book beside it; the
    // others send a market its book in place of its top.
    let top_and_depth = matches!(
        (venue, perp),
        (Venue::Kraken | Venue::Deribit, _) | (Venue::Mexc, false) | (Venue::Kucoin, _)
    );
    let mut kinds = match (top_and_depth, entry.depth) {
        (true, true) => vec![ObsKind::BookTop, ObsKind::Depth],
        (_, true) => vec![ObsKind::Depth],
        (_, false) => vec![ObsKind::BookTop],
    };
    let marks: &[ObsKind] = match venue {
        Venue::Dydx => &[ObsKind::MarkPrice],
        Venue::Coinbase | Venue::Bitstamp | Venue::Toobit => &[],
        _ => &[ObsKind::MarkPrice, ObsKind::IndexPrice],
    };
    if perp {
        kinds.extend_from_slice(marks);
    }
    kinds
}

/// An observation of `kind` at `price`, with nothing else set.
pub(crate) fn observation(
    entry: &InstrumentEntry,
    kind: ObsKind,
    price: Fixed,
    local_recv_ns: u64,
) -> Observation {
    Observation {
        instrument: entry.instrument.clone(),
        kind,
        price,
        bid: None,
        ask: None,
        bid_qty: None,
        ask_qty: None,
        depth_notional_1bp: None,
        exchange_time_ns: None,
        local_recv_ns,
        seq: None,
        book: None,
        funding: None,
    }
}

/// A JSON value parsed from its raw text.
pub(crate) fn parse<'a, T: serde::Deserialize<'a>>(
    raw: &'a serde_json::value::RawValue,
) -> Result<T, DecodeError> {
    Ok(serde_json::from_str(raw.get())?)
}

/// The mid of a quote, or the bid when the sum overflows.
pub(crate) fn mid(bid: Fixed, ask: Fixed) -> Fixed {
    bid.checked_add(ask)
        .and_then(|sum| sum.checked_div(Fixed::from_int(2).ok()?))
        .unwrap_or(bid)
}

/// A size in coins: contracts times the contract size, where the venue counts
/// in contracts.
pub(crate) fn base_units(size: Fixed, contract_size: Option<Fixed>) -> Fixed {
    contract_size
        .and_then(|contract| size.checked_mul(contract))
        .unwrap_or(size)
}

/// A best bid and ask, then their sizes; `None` when a side is absent.
pub(crate) type Top = Option<((Fixed, Fixed), (Fixed, Fixed))>;

/// A best bid and ask as a book top, priced at the mid. `parse` reads the
/// quote, so that its errors name the instrument.
///
/// # Errors
///
/// [`DecodeError::Halted`] for an absent side or one at zero or below: the book
/// is empty. [`DecodeError::Lost`] when `parse` fails, so the old quote stops too.
pub(crate) fn book_top(
    entry: &InstrumentEntry,
    parse: impl FnOnce() -> Result<Top, DecodeError>,
    exchange_time_ns: Option<u64>,
    local_recv_ns: u64,
) -> Result<Observation, DecodeError> {
    let top = parse().map_err(|error| DecodeError::lost(&entry.instrument, error))?;
    let Some(((bid, ask), (bid_qty, ask_qty))) = top else {
        return Err(DecodeError::halted(&entry.instrument));
    };
    if !bid.is_positive() || !ask.is_positive() {
        return Err(DecodeError::halted(&entry.instrument));
    }
    Ok(Observation {
        bid: Some(bid),
        ask: Some(ask),
        bid_qty: Some(bid_qty),
        ask_qty: Some(ask_qty),
        exchange_time_ns,
        ..observation(entry, ObsKind::BookTop, mid(bid, ask), local_recv_ns)
    })
}

/// The funding state of an instrument once a rate is known: the rate over `basis`, and the
/// open interest in `unit`.
pub(crate) fn funding(
    entry: &InstrumentEntry,
    state: &LastFunding,
    basis: FundingBasis,
    unit: OpenInterestUnit,
    local_recv_ns: u64,
) -> Option<Observation> {
    let rate = state.rate?;
    let info = FundingInfo {
        predicted: state.predicted,
        interval_ns: state.interval_ns,
        next_funding_time_ns: state.next_funding_time_ns,
        settled: state.settled,
        open_interest: state.open_interest.map(|amount| (amount, unit)),
        ..FundingInfo::new(basis)
    };
    Some(Observation {
        funding: Some(Arc::new(info)),
        ..observation(entry, ObsKind::Funding, rate, local_recv_ns)
    })
}

/// Parses a decimal that arrived as a JSON string.
pub(crate) fn decimal(field: &'static str, value: &str) -> Result<Fixed, DecodeError> {
    value.parse().map_err(|_| DecodeError::BadDecimal {
        field,
        value: value.to_owned(),
    })
}

/// Parses a whole number that arrived as a JSON string, such as a time in
/// milliseconds.
pub(crate) fn integer(field: &'static str, value: &str) -> Result<u64, DecodeError> {
    value.parse().map_err(|_| DecodeError::BadDecimal {
        field,
        value: value.to_owned(),
    })
}

/// Parses a decimal that arrived as a bare JSON number.
///
/// Takes the **raw literal text** rather than a parsed `f64`. Kraken v2 sends
/// prices as JSON numbers, and routing those through a double would quietly lose
/// precision on exactly the values that matter. `serde_json::value::RawValue`
/// hands back the original characters, so the fixed-point parser sees what the
/// venue actually wrote.
pub(crate) fn decimal_literal(
    field: &'static str,
    raw: &serde_json::value::RawValue,
) -> Result<Fixed, DecodeError> {
    decimal(field, raw.get().trim_matches('"'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InstrumentMap;
    use crate::testing::{fixed, instrument};
    use oracle_types::MarketKind;

    fn kinds_of(venue: Venue, market: MarketKind, depth: bool) -> Vec<ObsKind> {
        let spec = instrument("X", market);
        let spec = if depth { spec.with_depth() } else { spec };
        let map = InstrumentMap::new(venue, market, &[spec]).expect("a map");
        moving_kinds(venue, map.lookup("X").expect("the instrument"))
    }

    /// The silence check expects what each subscription sends, no more.
    #[test]
    fn each_venue_expects_the_moving_values_it_subscribes_to() {
        use ObsKind::{BookTop, Depth, IndexPrice, MarkPrice};
        let perp = MarketKind::LinearPerp;
        assert_eq!(kinds_of(Venue::Gate, MarketKind::Spot, true), [Depth]);
        assert_eq!(kinds_of(Venue::Gate, MarketKind::Spot, false), [BookTop]);
        assert_eq!(
            kinds_of(Venue::Deribit, MarketKind::InversePerp, false),
            [BookTop, MarkPrice, IndexPrice]
        );
        assert_eq!(kinds_of(Venue::Dydx, perp, true), [Depth, MarkPrice]);
        assert_eq!(kinds_of(Venue::Coinbase, MarketKind::Spot, true), [Depth]);
        assert_eq!(kinds_of(Venue::Toobit, MarketKind::Spot, true), [Depth]);
        assert_eq!(kinds_of(Venue::Toobit, MarketKind::Spot, false), [BookTop]);
    }

    /// 50 contracts of 0.01 BTC are half a bitcoin.
    #[test]
    fn swap_sizes_become_base_units() {
        assert_eq!(base_units(fixed("50"), Some(fixed("0.01"))), fixed("0.5"));
        assert_eq!(base_units(fixed("50"), None), fixed("50"));
    }

    #[test]
    fn json_numbers_keep_their_literal_precision() {
        // Kraken sends bare numbers. The literal text must reach the parser.
        let raw: Box<serde_json::value::RawValue> =
            serde_json::from_str("64312.123456789012").expect("valid json");
        assert_eq!(
            decimal_literal("bid", &raw).expect("parses").to_string(),
            "64312.123456789012"
        );
    }

    #[test]
    fn quoted_and_bare_numbers_both_parse() {
        let quoted: Box<serde_json::value::RawValue> =
            serde_json::from_str("\"1.5\"").expect("valid json");
        assert_eq!(
            decimal_literal("p", &quoted).expect("parses").to_string(),
            "1.5"
        );
    }

    #[test]
    fn bad_decimals_name_the_offending_value() {
        assert_eq!(
            decimal("bid", "oops"),
            Err(DecodeError::BadDecimal {
                field: "bid",
                value: "oops".to_owned()
            })
        );
    }
}
