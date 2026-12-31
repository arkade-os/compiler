A builtin operand that, on some path through the function, takes a value the builtin rejects, so a spend on that path always fails. The message names the builtin, the operand and the value.

```
int p = -5;
require(checkTime(p));
```

Fix: pass a value inside the builtin's range on every path, or check the value with a `require` before the call.
