//! Grants: an app may spend from the wallet only within a limit the user approved for it.
//! A grant belongs to the module that asked for it (the host names the caller), is for one
//! mint and unit, and allows up to `limit` per period. What comes back to the wallet (change,
//! coins an app returns unused) counts back.

use serde::{Deserialize, Serialize};

pub const DAY_MS: u64 = 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Period {
    Day,
    Week,
    Month,
    /// Once, in total, until revoked.
    Total,
}

impl Period {
    pub fn parse(s: &str) -> Option<Period> {
        match s {
            "day" => Some(Period::Day),
            "week" => Some(Period::Week),
            "month" => Some(Period::Month),
            "total" => Some(Period::Total),
            _ => None,
        }
    }

    /// Which period `now` falls in (UTC days, 7-day weeks, 30-day months).
    pub fn index(self, now_ms: u64) -> u64 {
        match self {
            Period::Day => now_ms / DAY_MS,
            Period::Week => now_ms / (7 * DAY_MS),
            Period::Month => now_ms / (30 * DAY_MS),
            Period::Total => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantState {
    Pending,
    Active,
    Denied,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    pub id: String,
    /// The module that asked, as the host named it. Only it may spend.
    pub app: String,
    /// The mint it spends from. While pending, the app's first choice.
    pub mint: String,
    /// The mints the app can use, when it named more than one: the user picks one on approval.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
    pub unit: String,
    pub limit: u64,
    pub period: Period,
    /// What the app says it is for, shown to the user as the app's own words.
    pub reason: String,
    pub state: GrantState,
    pub created_at: u64,
    pub decided_at: Option<u64>,
    /// Spent in `period_index`, net of what came back.
    pub spent: u64,
    pub period_index: u64,
    /// Spent over the grant's life, net.
    pub spent_total: u64,
}

impl Grant {
    fn roll(&mut self, now_ms: u64) {
        let i = self.period.index(now_ms);
        if i != self.period_index {
            self.period_index = i;
            self.spent = 0;
        }
    }

    /// What the app may still spend this period.
    pub fn left(&mut self, now_ms: u64) -> u64 {
        self.roll(now_ms);
        if self.state != GrantState::Active {
            return 0;
        }
        self.limit.saturating_sub(self.spent)
    }

    /// Takes `amount` out of this period's budget, or says how much is left.
    pub fn charge(&mut self, amount: u64, now_ms: u64) -> Result<(), u64> {
        let left = self.left(now_ms);
        if amount > left {
            return Err(left);
        }
        self.spent += amount;
        self.spent_total += amount;
        Ok(())
    }

    /// Coins came back (change, or unused coins returned).
    pub fn refund(&mut self, amount: u64, now_ms: u64) {
        self.roll(now_ms);
        self.spent = self.spent.saturating_sub(amount);
        self.spent_total = self.spent_total.saturating_sub(amount);
    }
}

/// What an app may ask for at most, so a request can't be a wall of digits.
pub const MAX_LIMIT: u64 = 1_000_000_000;
pub const MAX_REASON: usize = 200;

#[cfg(test)]
mod tests {
    use super::*;

    fn g() -> Grant {
        Grant {
            choices: vec![],
            id: "g".into(),
            app: "a".into(),
            mint: "m".into(),
            unit: "credit".into(),
            limit: 100,
            period: Period::Day,
            reason: String::new(),
            state: GrantState::Active,
            created_at: 0,
            decided_at: None,
            spent: 0,
            period_index: 0,
            spent_total: 0,
        }
    }

    #[test]
    fn limit_per_period() {
        let mut g = g();
        assert!(g.charge(60, 1).is_ok());
        assert_eq!(g.charge(50, 2), Err(40));
        g.refund(20, 3);
        assert_eq!(g.left(3), 60);
        // next day: the budget is back, the total remembers
        assert_eq!(g.left(DAY_MS + 1), 100);
        assert_eq!(g.spent_total, 40);
    }

    #[test]
    fn only_active_grants_spend() {
        for s in [GrantState::Pending, GrantState::Denied, GrantState::Revoked] {
            let mut g = g();
            g.state = s;
            assert_eq!(g.charge(1, 1), Err(0));
        }
    }
}
