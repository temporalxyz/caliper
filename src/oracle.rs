use {
    crate::spec::{ComputeUnitOracle, OracleSpec},
    serde::Serialize,
};

#[derive(Debug, Clone, Serialize)]
pub struct OraclePolicy {
    pub compute_units: ComputeUnitPolicy,
}

impl Default for OraclePolicy {
    fn default() -> Self {
        Self {
            compute_units: ComputeUnitPolicy::Exact,
        }
    }
}

impl OraclePolicy {
    pub fn from_spec(spec: Option<&OracleSpec>) -> Self {
        let Some(spec) = spec else {
            return Self::default();
        };
        let compute_units = match &spec.compute_units {
            Some(ComputeUnitOracle::Exact) | None => ComputeUnitPolicy::Exact,
            Some(ComputeUnitOracle::Threshold { max_delta }) => ComputeUnitPolicy::Threshold {
                max_delta: *max_delta,
            },
            Some(ComputeUnitOracle::MaxIncrease { max_increase }) => {
                ComputeUnitPolicy::MaxIncrease {
                    max_increase: *max_increase,
                }
            }
            Some(ComputeUnitOracle::MaxRatio {
                numerator,
                denominator,
            }) => ComputeUnitPolicy::MaxRatio {
                numerator: *numerator,
                denominator: *denominator,
            },
        };
        Self { compute_units }
    }

    pub fn state_only() -> Self {
        Self {
            compute_units: ComputeUnitPolicy::RecordOnly,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum ComputeUnitPolicy {
    RecordOnly,
    Exact,
    Threshold { max_delta: u64 },
    MaxIncrease { max_increase: u64 },
    MaxRatio { numerator: u64, denominator: u64 },
}

impl ComputeUnitPolicy {
    pub fn evaluate(&self, expected: u64, actual: u64) -> (bool, String) {
        match self {
            Self::RecordOnly => (true, "record-only".to_string()),
            Self::Exact => (expected == actual, "exact".to_string()),
            Self::Threshold { max_delta } => {
                let delta = actual.abs_diff(expected);
                (
                    delta <= *max_delta,
                    format!("threshold(max_delta={max_delta})"),
                )
            }
            Self::MaxIncrease { max_increase } => (
                actual <= expected.saturating_add(*max_increase),
                format!("max-increase(max_increase={max_increase})"),
            ),
            Self::MaxRatio {
                numerator,
                denominator,
            } => {
                let actual_scaled = u128::from(actual) * u128::from(*denominator);
                let expected_scaled = u128::from(expected) * u128::from(*numerator);
                (
                    actual_scaled <= expected_scaled,
                    format!("max-ratio(numerator={numerator},denominator={denominator})"),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ComputeUnitPolicy;

    #[test]
    fn max_increase_only_allows_budgeted_regression() {
        let policy = ComputeUnitPolicy::MaxIncrease { max_increase: 10 };
        assert!(policy.evaluate(100, 110).0);
        assert!(policy.evaluate(100, 90).0);
        assert!(!policy.evaluate(100, 111).0);
    }

    #[test]
    fn max_ratio_enforces_candidate_ceiling() {
        let policy = ComputeUnitPolicy::MaxRatio {
            numerator: 1,
            denominator: 10,
        };
        assert!(policy.evaluate(1_000, 100).0);
        assert!(!policy.evaluate(1_000, 101).0);
    }

    #[test]
    fn threshold_is_symmetric() {
        let policy = ComputeUnitPolicy::Threshold { max_delta: 5 };
        assert!(policy.evaluate(100, 95).0);
        assert!(policy.evaluate(100, 105).0);
        assert!(!policy.evaluate(100, 106).0);
    }
}
