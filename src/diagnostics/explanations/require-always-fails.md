A `require` whose condition is false on every spend, worked out from constants at compile time, so the function it is in can never be spent.

```
require(1 + 1 == 3);
```

Fix: compare against the value the spend supplies, such as a parameter or a field of the transaction, or correct the constant.
