# Escrow

The buyer locks coins. An oracle releases `amount` to the seller, or the timeout returns the coins to the buyer.

`BilateralEscrow` names both parties. `TokenizedEscrow` keeps the buyer fixed and represents the seller as one claim. `complete` then pays `ClaimVault`, and the holder redeems by burning that claim. A timeout refund does not require the claim, so the seller cannot block it by holding the token. After a refund the claim has no payout.

```mermaid
flowchart TD
  complete["complete<br/>operator<br/>oracle attestation"]
  cancel["cancel<br/>operator<br/>checkTime(timeoutAt)"]
  renew["renew<br/>operator<br/>next batch"]
  unilateral["unilateral<br/>both parties, or the buyer alone when tokenized<br/>older(operatorExitDelay)"]

  complete --> pay["0 · seller script, or ClaimVault · ≥ amount"]
  complete --> surplus["1 · buyer script · surplus above 330"]
  cancel --> refund["0 · buyer script · ≥ input"]
```

`oracleMsg` is the 32-byte payload the oracle signs. The contract commits `sha256` of that payload, so a longer message does not fit the parameter. A surplus of 330 sats or less is unconstrained, so a slight overfund cannot block the release. `complete` and `cancel` require a single input so two escrow outputs cannot share one payout.

`cancel` reads the operator's clock in Unix seconds through `checkTime`. The operator rebuilds an offchain spend of this path with nLockTime 0, so the check is that clock.
