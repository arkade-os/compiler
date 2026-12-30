Two results of the same hash function compared with `==` or `!=`.

They match exactly when the hashed data does, so hashing both sides only adds bytes and work.

Fix: compare the data directly. Allow it in a collision bounty, which pays for different data with equal hashes: `@allow(hashed-comparison, "collision bounty")`.

Reported on the comparison, so an attribute on the statement holding it, its function or the contract applies to it.
