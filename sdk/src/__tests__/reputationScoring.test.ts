import {
  aggregateReputationCategories,
  getReputationCategoryBreakdown,
  getReputationTier,
  ReputationTierChangeEmitter,
  recalculateDecayedScore,
} from '../reputationScoring';
import { ReputationTier } from '../types';

describe('reputation scoring helpers', () => {
  it('normalizes configurable category weights into a composite score', () => {
    expect(aggregateReputationCategories({
      transaction_reliability: 1000,
      credential_trustworthiness: 500,
      community_trust: 250,
      activity_volume: 0,
    }, {
      transaction_reliability: 2,
      credential_trustworthiness: 1,
      community_trust: 1,
      activity_volume: 0,
    })).toBe(688);
    expect(getReputationCategoryBreakdown({
      transaction_reliability: 1000,
      credential_trustworthiness: 500,
      community_trust: 250,
      activity_volume: 0,
    }).aggregateScore).toBe(600);
  });

  it('weights newer events more heavily and includes decay metadata', () => {
    const result = recalculateDecayedScore([
      { score: 1000, timestamp: 0, eventType: 'old' },
      { score: 0, timestamp: 86_400_000, eventType: 'recent' },
    ], { decayRatePerDay: Math.log(2), now: 86_400_000 });
    expect(result.score).toBe(333);
    expect(result.history[0].decayFactor).toBeCloseTo(0.5);
    expect(result.history[1].decayFactor).toBe(1);
    expect(recalculateDecayedScore([], { decayRatePerDay: 0.2, fallbackScore: 50 }).score).toBe(50);
  });

  it('maps configurable score ranges to badges and emits boundary transitions', () => {
    expect(getReputationTier(751).tier).toBe(ReputationTier.Platinum);
    const emitter = new ReputationTierChangeEmitter();
    const listener = jest.fn();
    emitter.onTierChanged(listener);
    emitter.update(200);
    emitter.update(300);
    expect(listener).toHaveBeenCalledWith(expect.objectContaining({
      previous: expect.objectContaining({ tier: ReputationTier.Bronze }),
      current: expect.objectContaining({ tier: ReputationTier.Silver }),
    }));
  });
});

// Deterministic PRNG so property-style failures are reproducible and can be
// turned into regression tests with the recorded seed.
function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

const PROPERTY_CASES = 200;

describe('reputation scoring invariants (property-style)', () => {
  it('keeps composite scores within the documented 0..1000 range', () => {
    const rng = createRng(0x5eed01);
    for (let i = 0; i < PROPERTY_CASES; i += 1) {
      const categories = {
        transaction_reliability: Math.floor(rng() * 1001),
        credential_trustworthiness: Math.floor(rng() * 1001),
        community_trust: Math.floor(rng() * 1001),
        activity_volume: Math.floor(rng() * 1001),
      };
      const weights = {
        transaction_reliability: rng() * 3,
        credential_trustworthiness: rng() * 3,
        community_trust: rng() * 3,
        activity_volume: rng() * 3,
      };
      const score = aggregateReputationCategories(categories, weights);
      expect(Number.isFinite(score)).toBe(true);
      expect(score).toBeGreaterThanOrEqual(0);
      expect(score).toBeLessThanOrEqual(1000);
    }
  });

  it('is order-independent with respect to category aggregation', () => {
    const rng = createRng(0x5eed02);
    for (let i = 0; i < PROPERTY_CASES; i += 1) {
      const categories = {
        transaction_reliability: Math.floor(rng() * 1001),
        credential_trustworthiness: Math.floor(rng() * 1001),
        community_trust: Math.floor(rng() * 1001),
        activity_volume: Math.floor(rng() * 1001),
      };
      const weights = {
        transaction_reliability: rng() * 3,
        credential_trustworthiness: rng() * 3,
        community_trust: rng() * 3,
        activity_volume: rng() * 3,
      };
      const reversed = {
        activity_volume: categories.activity_volume,
        community_trust: categories.community_trust,
        credential_trustworthiness: categories.credential_trustworthiness,
        transaction_reliability: categories.transaction_reliability,
      };
      expect(aggregateReputationCategories(categories, weights))
        .toBe(aggregateReputationCategories(reversed, weights));
    }
  });

  it('decays monotonically non-increasing in elapsed time', () => {
    const rng = createRng(0x5eed03);
    for (let i = 0; i < PROPERTY_CASES; i += 1) {
      const baseScore = Math.floor(rng() * 1001);
      const decayRatePerDay = rng() * 0.5;
      const now = Math.floor(rng() * 1_000_000_000);
      const events = [{ score: baseScore, timestamp: 0, eventType: 'seed' }];
      let previous = recalculateDecayedScore(events, { decayRatePerDay, now }).score;
      for (let step = 1; step <= 5; step += 1) {
        const later = now + step * 86_400_000;
        const current = recalculateDecayedScore(events, { decayRatePerDay, now: later }).score;
        expect(current).toBeLessThanOrEqual(previous);
        expect(current).toBeGreaterThanOrEqual(0);
        expect(current).toBeLessThanOrEqual(1000);
        previous = current;
      }
    }
  });

  it('maps tiers consistently with the numeric thresholds at boundaries', () => {
    const rng = createRng(0x5eed04);
    const samples = [0, 1, 299, 300, 301, 599, 600, 601, 750, 751, 1000];
    for (let i = 0; i < PROPERTY_CASES; i += 1) {
      samples.push(Math.floor(rng() * 1001));
    }
    for (const score of samples) {
      const tier = getReputationTier(score).tier;
      if (score >= 751) {
        expect(tier).toBe(ReputationTier.Platinum);
      } else if (score >= 600) {
        expect(tier).toBe(ReputationTier.Silver);
      } else {
        expect(tier).toBe(ReputationTier.Bronze);
      }
    }
  });

  it('does not overflow or underflow for extreme inputs', () => {
    const extremes = [0, 1, 1000, Number.MAX_SAFE_INTEGER, -1, -1000];
    for (const value of extremes) {
      const score = aggregateReputationCategories({
        transaction_reliability: value,
        credential_trustworthiness: value,
        community_trust: value,
        activity_volume: value,
      });
      expect(Number.isFinite(score)).toBe(true);
      expect(score).toBeGreaterThanOrEqual(0);
      expect(score).toBeLessThanOrEqual(1000);
    }
    const decayed = recalculateDecayedScore(
      [{ score: 1000, timestamp: 0, eventType: 'extreme' }],
      { decayRatePerDay: 10, now: Number.MAX_SAFE_INTEGER },
    );
    expect(Number.isFinite(decayed.score)).toBe(true);
    expect(decayed.score).toBeGreaterThanOrEqual(0);
    expect(decayed.score).toBeLessThanOrEqual(1000);
  });
});
