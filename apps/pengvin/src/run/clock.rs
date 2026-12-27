//! Timestamps in the run's log and record names.

use crate::portable::{self, LocalTime, Time};

pub fn now() -> Time {
    portable::now()
}

fn local(at: Time) -> Option<LocalTime> {
    portable::local_time(at)
}

pub fn compact(at: Time) -> String {
    local(at).map_or_else(String::new, |t| {
        format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            t.year, t.month, t.day, t.hour, t.minute, t.second
        )
    })
}

pub fn iso(at: Time) -> String {
    local(at).map_or_else(String::new, |t| {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}",
            t.year,
            t.month,
            t.day,
            t.hour,
            t.minute,
            t.second,
            t.offset_text()
        )
    })
}

/// "Dec 14" this year, "Dec 14, 2025" before it.
pub fn date(at: Time) -> String {
    let (Some(t), Some(now)) = (local(at), local(now())) else {
        return compact(at);
    };
    if t.year == now.year {
        format!("{} {}", t.month_name(), t.day)
    } else {
        format!("{} {}, {}", t.month_name(), t.day, t.year)
    }
}

pub fn journal(at: Time) -> String {
    local(at).map_or_else(String::new, |t| {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            t.year, t.month, t.day, t.hour, t.minute, t.second
        )
    })
}
