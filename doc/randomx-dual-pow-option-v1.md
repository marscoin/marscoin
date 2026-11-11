# Two proof-of-work lanes: an option for MQ-43 (v1, discussion draft)

Status: proposal for discussion. Nothing here is implemented or scheduled.

MQ-43 lists three ways to bring RandomX to mainnet: stay on merged-mined
scrypt, switch to standalone RandomX, or merge-mine RandomX with Monero. This
note describes a fourth: keep merged-mined scrypt and add RandomX beside it,
each as its own lane with its own difficulty, and shift the balance over time.

The reason to consider it is that it separates two things the other options
tie together. Merged mining gives the chain its resistance to attack. It does
not give it a steady rhythm, as the measurements below show. A second lane of
dedicated miners can supply the rhythm without giving up the resistance, and it
lets RandomX start small and grow, where a hard switch asks it to carry the
whole chain on its first day.

## 1. What mainnet looks like today

Measured from block headers 3,538,862 to 3,598,861 (2026-08-17 to 2026-11-10,
85.8 days), read from a public Electrum server. The pool is identified by the
tag in the parent chain's coinbase.

| | Measured | A steady miner would give |
|---|---|---|
| Mean spacing | 123.5 s | 123 s |
| Median spacing | 26 s | 85 s |
| Blocks within 10 s of the previous one | 27% | 8% |
| Gaps over 30 minutes | 488 | 0 |
| Longest gap | 2 h 8 min | |
| Share of clock time inside gaps over 10 minutes | 49% | 4% |
| Fastest run of 234 blocks | 2 h 40 min | about 8 h |

- **One pool mines 98.3% of blocks** (coinbase tag "LSoftware DMCC"; parent
  chain Litecoin). Three small pools share 1.6%. One block in 60,000 was mined
  directly, without merged mining.
- **That pool's work on Marscoin is intermittent.** Two thirds of blocks arrive
  in runs of five or more, seconds apart. A typical run lasts about 40 seconds
  and the typical pause between runs is about four minutes. Inside runs the
  hashrate is around 10% of Litecoin's; averaged over time it was about 2%
  until mid-October 2026.
- **The average fell about tenfold from 2026-10-16**, to about 0.2% of
  Litecoin's hashrate by early November. Difficulty followed, from about 1.4
  million to about 117,000.
- **ASERT is working as specified.** The observed difficulty matches a 7,200 s
  half-life and 123 s spacing exactly, and the mean spacing is on target. No
  difficulty rule can follow hashrate that switches on and off within a minute
  without becoming easy to manipulate.

Why the pool's Marscoin work comes and goes is not known. Only the pool can
say.

- **Mining pays almost nothing.** The chain is past its ninth halving: the
  subsidy is 0.09765625 MARS per block, about 69 MARS a day for all miners
  together (roughly 4 US dollars a day at November 2026 prices), and it halves
  again at block 3,956,990. Fees are negligible. Merged miners carry Marscoin
  because it costs them nothing extra, not because it pays.

The practical effects: confirmation times are unpredictable (an hour for two
confirmations on 2026-11-10), and anything timed in blocks is unreliable.
Atomic swaps assumed Marscoin blocks run at most 15% fast; 234 blocks have
passed in a third of the expected time.

## 2. The proposal

### 2.1 Two lanes

- **Scrypt lane.** As today: scrypt proof of work, merged mining allowed, chain
  ID 0x029c.
- **RandomX lane.** RandomX with the chain-bound key of MQ-16. No merged
  mining.

A block belongs to exactly one lane, marked in its version. Both kinds of
block carry the same transactions, the same reward and the same rules for
everything except proof of work. They form one chain.

### 2.2 A difficulty for each lane

Each lane runs its own ASERT with its own anchor and its own spacing, counting
only its own blocks:

```
target(lane) = anchor_target(lane) * 2^((t_parent - t_anchor(lane) - T(lane) * (n(lane) + 1)) / half_life)
```

- `n(lane)` is the number of that lane's blocks since its anchor.
- `t_parent` is the header time of the chain's previous block, whichever lane
  mined it. There is deliberately no quantity of the form "time since this
  lane's last block": that is what was exploited on Verge (section 4).
- `T(scrypt)` and `T(randomx)` are chosen so that together the lanes give one
  block per 123 seconds: `1/T(scrypt) + 1/T(randomx) = 1/123`.

Because each lane keeps its own schedule, the RandomX lane carries on at its
pace when the scrypt pool is away, and the scrypt lane's bursts no longer drag
the whole chain's difficulty up and down.

| RandomX share of blocks | T(randomx) | T(scrypt) |
|---|---|---|
| 25% | 492 s | 164 s |
| 50% | 246 s | 246 s |
| 75% | 164 s | 492 s |

Total issuance is unchanged, since the total block rate is unchanged.

### 2.3 Which chain wins

This is the hard part. Today the chain with the most accumulated work wins, and
work is read from each block's target. A scrypt hash and a RandomX hash are not
comparable, so adding their targets together would let whichever lane happens
to have the larger numbers decide the chain.

The rule must have this property: **an attacker who dominates one lane must not
be able to outweigh the honest chain without also being strong in the other.**

A starting point is the rule Myriadcoin has used since its block 1,400,000
(`GetGeometricMeanPrevWork` in its `chain.cpp`): a block's weight is the
geometric mean of its own work and the work of the most recent block of each
other algorithm, with the other algorithms' contribution decaying to zero over
100 blocks. For two lanes:

```
weight(block) = sqrt( work(block) * decay * work(latest block of the other lane) )
```

With this rule the weight of a chain grows with the product of the two lanes'
difficulties. An attacker with `a` times the honest RandomX hashrate and `b`
times the honest scrypt hashrate gains weight at about `sqrt(a * b)` times the
honest rate. Dominating one lane alone is not enough if the other is weak, but
a large enough advantage in one can offset weakness in the other. Whether that
is acceptable, and whether a stricter rule (for example one based on the
weaker lane) is workable, needs analysis before anything is built. See open
question 1.

### 2.4 A limit on runs

A consensus rule that no more than N consecutive blocks may come from one lane.
Myriadcoin has had such a rule since its block 740,000 (six in a row, among
five algorithms).

It serves two purposes: it guarantees both lanes appear in any stretch of the
chain, which the weight rule and light clients rely on, and it caps bursts. The
longest scrypt burst in the measured period was 103 blocks in 12.5 minutes.

N has to be large enough that it rarely binds in normal operation, because a
lane that is held back falls behind its schedule and its difficulty drifts
down. With independent lanes the chance of a natural run of k blocks from a
lane with share p is p^k:

| Lane share | Run length reached about once per 1,000 blocks |
|---|---|
| 50% | 10 |
| 75% | 24 |

How the limit should interact with a lane's difficulty schedule while it is
being held back is open question 2.

### 2.5 Easing in

The RandomX share starts small and rises in steps at fixed heights, for
example 25%, then 50%. Each step re-anchors both lanes' ASERT at that height
with the new spacings. Whether there is a final step that retires the scrypt
lane is a separate decision that does not have to be made at activation.

Activation and each step would be buried heights, as for the other upgrade
rules: AuxPoW version bits rule out BIP9 signalling. A vote of the Republic
can decide a step, but it takes effect through a release that sets the height.

## 3. What it would and would not fix

An illustration, not a prediction: the measured scrypt pattern slowed to its
lane's pace, merged with a steady RandomX lane, ignoring the run limit and any
change in the pool's behaviour.

| | Today | RandomX at 25% | RandomX at 50% |
|---|---|---|---|
| Gaps over 30 minutes in 85.8 days | 488 | 72 | 10 |
| Longest gap | 128 min | 69 min | 34 min |
| Share of time inside gaps over 10 minutes | 49% | 29% | 15% |
| Median spacing | 26 s | 43 s | 63 s |
| Fastest 234 blocks | 2.7 h | 2.1 h | 2.9 h |

- **Long stalls mostly go away.** The steady lane bounds how long the chain
  can stand still.
- **Bursts remain** unless the run limit catches them. The fastest stretches
  are not improved by the second lane alone, so anything timed in blocks still
  needs generous margins.
- **It depends on the RandomX lane actually being steady**, which means many
  independent miners. One dominant RandomX miner could reproduce the problem.

## 4. What other chains learned

- **Myriadcoin** (five algorithms, per-algorithm difficulty). Its source shows
  four successive chain-weight rules: raw work, fixed per-algorithm factors,
  an average with the other algorithms' latest work, and finally the geometric
  mean with decay. The run limit was set to six, tightened to three, and set
  back to six. The history suggests the first rule a project picks is unlikely
  to be the last.
- **Verge** (five algorithms). In April and May 2018 attackers submitted blocks
  with false timestamps, which made the per-algorithm difficulty calculation
  see a long gap and collapse that algorithm's difficulty; they then needed to
  dominate only that one algorithm. A first fix that limited consecutive blocks
  per algorithm was bypassed by using two algorithms. Sources differ on the
  details. The lessons taken here: lane difficulty must not depend on the time
  since the lane's last block, timestamp bounds matter more with lanes than
  without, and a run limit is not a substitute for a sound weight rule.
- **DigiByte** (five algorithms) is the longest-running example. Its rules were
  not reviewed from source for this note.

## 5. Costs and risks

- **Consensus complexity.** Two difficulty tracks, a new chain-weight rule and
  a run limit, in code where mistakes fork the chain. This is considerably
  more than a switch of hash function.
- **The cheaper lane is the attack surface.** RandomX hashrate can be rented or
  run on botnets (MQ-43). The weight rule and run limit are what stand between
  that and the chain; they have to be right.
- **Light clients.** Header verification for RandomX-lane blocks needs the
  RandomX cache (about 256 MB in light mode), which is heavy for a phone.
  Phones could verify scrypt-lane blocks and rely on the run limit to bound how
  many RandomX-lane blocks sit between them. Electrum servers and wallets need
  changes either way.
- **Pools.** Scrypt pools see a slower lane (fewer Marscoin blocks per day).
  They also need the lane marker in the version field.
- **Nobody is paid to mine the second lane.** Standalone RandomX miners have
  real costs, and at today's subsidy the whole lane would share a few dollars
  a day. Without a new source of reward (a treasury that pays miners, a change
  to issuance, or fees that do not exist yet) the RandomX lane would be mined
  by volunteers only, and would be cheap to dominate. This applies equally to
  the standalone RandomX option in MQ-43, and it has to be settled before
  either is taken further.
- **One more hard fork to coordinate**, though it would take the place of the
  RandomX fork in the current plan, not add to it.

## 6. What marsqnet can and cannot test

Can test, on a marsqnet v3 with both lanes:
- two ASERT tracks holding their spacings, alone and together;
- the chain-weight rule under staged attacks: one lane given a large hashrate
  advantage, false timestamps, withheld private chains;
- the run limit, including a lane switched on and off in the pattern measured
  on mainnet;
- re-anchoring at a share step;
- header sync and validation cost with mixed lanes.

Cannot test: who would mine the RandomX lane on mainnet, how much, and how
steadily; and what an attack would cost in practice. These are economic.

## 7. Open questions

1. **The chain-weight rule.** Is the geometric mean sufficient, given that
   strength in one lane can offset weakness in the other? What does a stricter
   rule cost in complexity and in liveness when one lane goes quiet?
2. **Run limit and difficulty.** When the limit holds a lane back, should that
   lane's schedule pause, so its difficulty does not drift down?
3. **Starting share and steps.** 25% then 50% is a placeholder.
4. **Timestamp bounds.** The current future limit of 7,200 s lets one block
   halve the next block's difficulty. Should it be tightened at activation?
5. **End state.** Both lanes indefinitely, or a date or condition at which
   merged mining ends?
6. **Who pays the miners.** See section 5. Is the Republic willing to fund
   mining from a treasury or to change issuance?
7. **Order of forks.** The plan puts the post-quantum soft fork first. Does a
   two-lane hard fork change that order?

## 8. Decision asked of the owner

Whether this option should be added to MQ-43 and carried far enough to compare
with the other three: an analysis of the chain-weight rule, and a marsqnet v3
prototype of the two difficulty tracks.

Independently of that decision, two things would help mainnet now and need no
fork: asking the dominant pool why its Marscoin work is intermittent and what
changed in mid-October 2026, and inviting a second Litecoin pool to merge-mine
Marscoin continuously. A steady miner with even 0.2 to 0.5% of Litecoin's
hashrate would shorten typical stalls from tens of minutes to a few.
