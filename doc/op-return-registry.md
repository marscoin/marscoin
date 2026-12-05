# Marscoin `OP_RETURN` Prefix Registry

Status: active reference for Marscoin Core, Martian Republic, explorers, and
ecosystem indexers.

This registry reserves prefixes used by **consensus rules** so application
protocols can never collide with them, and documents the established
`OP_RETURN` formats used by the Martian Republic governance suite.

> **Policy limit:** Standard mempool relay accepts `OP_RETURN` outputs up to
> `MAX_OP_RETURN_RELAY = 256` bytes (`src/policy/policy.h`). Larger valid
> consensus rescue-reveal (`MRR`) outputs are explicitly exempted once rescue
> rules activate.

---

## 1. Consensus-Reserved Prefixes (Do Not Use for Applications)

| Prefix (hex / ASCII) | Protocol | Spec | Format |
| --- | --- | --- | --- |
| `MRC` + `0x01` (`4d524301`) | Post-quantum rescue commitment | `doc/quantum-emergency-rescue-v1.md` | 68-byte push: `"MRC" \|\| 0x01 \|\| AID(32) \|\| SDP(32)`, value `>= 0.01 MARS` (burned) |
| `MRR` + `0x01` (`4d525201`) | Post-quantum rescue reveal | `doc/quantum-emergency-rescue-v1.md` | 0-value output, chunked `<= 520`-byte pushes carrying rescue claims |
| `MRC` / `MRR` (`0x00`–`0xff`) | Reserved version space | — | Future consensus rescue versions |

---

## 2. Martian Republic Governance & Application Prefixes (Off-Consensus)

Interpreted strictly by off-chain indexers (and the planned opt-in
`-civicindex=1` node index). Consensus nodes **never** fetch IPFS CIDs or
enforce social governance state.

**Attribution rule:** Indexers **MUST** attribute named civic records using the
transaction's **spent input (`vin` prevout) address**, never the largest output
address (which breaks when change is routed to fresh HD addresses and allows
output spoofing).

| Prefix | Class | Meaning | Typical Payload |
| --- | --- | --- | --- |
| `GP_` | Named | General Public application | `GP_<ipfs_cid>` |
| `CT_` | Named | Citizenship record | `CT_<ipfs_cid>` |
| `ED_` | Named | Citizenship endorsement | `ED_<address_or_cid>` |
| `LB_` | Named | Research / citizen logbook entry | `LB_<ipfs_cid>` |
| `PR_` | Named | Congressional voting proposal | `PR_<ipfs_cid>` |
| `SP_` | Named | Signed public post / statement | `SP_<ipfs_cid>` |
| `MG_` | Named | Legacy civic wallet migration | `MG_<payload>` |
| `MV_` | Named | Civic identity move request | `MV_<cid_or_payload>` |
| `MA_` | Named | Civic identity move approval | `MA_<txid_or_payload>` |
| `MX_` | Named | Civic identity move objection | `MX_<txid_or_payload>` |
| `GD_` | Named | Civic guardian set designation (MQ-58) | `GD_<ipfs_cid>` |
| `GX_` | Named | Civic guardian set objection (MQ-58) | `GX_<txid>` |
| `VC_` | Named | STARK voting identity commitment (planned) | `VC_<hex_commitment>` |
| `PRY_` | Anonymous | Ballot vote: **Yes** (CoinShuffle) | `PRY_<proposal_id>` |
| `PRN_` | Anonymous | Ballot vote: **No** (CoinShuffle) | `PRN_<proposal_id>` |
| `PRA_` | Anonymous | Ballot vote: **Abstain** (CoinShuffle) | `PRA_<proposal_id>` |
| `VS_` | Anonymous | STARK secret-ballot vote anchor (planned) | `VS_<proposal_id>_<nullifier>_<Y\|N\|A>_<ipfs_cid>` |
| `LC_` | Named | Planetary land claim (planned) | `LC_<lat>_<lon>_<pixel_id>_<ipfs_cid>` |
| `LR_` | Named | Planetary land claim renewal (planned) | `LR_<pixel_id>_<year>` |
| `TP_` | Treasury | Ratified treasury disbursement proposal link | `TP_<proposal_id>` |

### Legacy Compatibility
- `MIGRATE:<new_address>` — historical wallet migration notice string.
- `Donation` — plain-text tag ignored by governance feed indexing.

---

## 3. Rules for Adding New Prefixes
1. Never start a new application prefix with `MRC` or `MRR`.
2. Use uppercase ASCII (`2–4` letters) followed by `_`.
3. Prefer CIDv1 IPFS hashes (`bafy…`) for off-chain documents; check that the
   full encoded script fits within `MAX_OP_RETURN_RELAY` (`256` bytes).
4. Add new prefixes to this file before emitting them on mainnet.
