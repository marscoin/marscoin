# Marscoin Emergency Rescue Aggregator (`WO-015` / `D-08`)

Stateless, zero-dependency Python 3 HTTP service that batches hiding **MRC v1** rescue commitments (`OP_RETURN <"MRC\x01" || AID || SDP>`, `0.01 MARS` burn each) into single `P2WPQH`-funded transactions.

Because `IsStandardTx` exempts canonical `MRC v1` outputs (with `nValue >= 0.01 MARS`) from `multi-op-return` once `H_r` activates, dozens of commitments fit in one standard transaction (each costing `~79` extra bytes).

## Security model
- **Zero custody / zero privacy leak:** Users submit only the two 32-byte tagged hashes `(aid, sdp)`. Never submit a secret `X`, seed, or reveal transaction to the aggregator!
- **Worst-case misbehavior:** A faulty aggregator can delay or drop a submission, never redirect or steal funds. Anyone can run an independent mirror.
- **Hot wallet isolation:** Keep only a small `mars1z...` (`P2WPQH`) balance in the aggregator's descriptor wallet.

## Quick start

```bash
python3 contrib/rescue-aggregator/aggregator.py \
  --bind 127.0.0.1 --port 8787 \
  --rpccookie ~/.marscoin/.cookie \
  --rpcwallet aggregator \
  --max-batch 50 --flush-interval 60 --rate-limit 10
```

Submit a commitment:
```bash
curl -X POST http://127.0.0.1:8787/commit \
  -H 'Content-Type: application/json' \
  -d '{"aid":"<64-hex>","sdp":"<64-hex>"}'
```
