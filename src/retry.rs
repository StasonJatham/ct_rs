use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    initial: Duration,
    maximum: Duration,
}

impl RetryPolicy {
    pub fn new(initial: Duration, maximum: Duration) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !initial.is_zero() && initial <= maximum,
            "retry base must be positive and no greater than the retry maximum"
        );
        Ok(Self { initial, maximum })
    }

    pub fn initial(self) -> Duration {
        self.initial
    }

    pub fn maximum(self) -> Duration {
        self.maximum
    }

    pub fn backoff(self) -> Backoff {
        Backoff {
            policy: self,
            next: self.initial,
        }
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        let initial = Duration::from_secs(5);
        Self {
            initial,
            maximum: initial * 32,
        }
    }
}

#[derive(Debug)]
pub struct Backoff {
    policy: RetryPolicy,
    next: Duration,
}

impl Backoff {
    pub fn reset(&mut self) {
        self.next = self.policy.initial;
    }

    pub fn step(&mut self) -> Duration {
        let delay = self.next;
        self.next = delay.saturating_mul(2).min(self.policy.maximum);
        delay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_caps_and_resets() {
        let ms = Duration::from_millis;
        let mut backoff = RetryPolicy::new(ms(25), ms(150)).unwrap().backoff();
        let delays = [25, 50, 100, 150, 150].map(ms);
        assert_eq!(delays.map(|_| backoff.step()), delays);
        backoff.reset();
        assert_eq!(backoff.step(), ms(25));
        assert!(RetryPolicy::new(ms(151), ms(150)).is_err());
    }
}
