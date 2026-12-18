A call to a function that is neither a builtin nor a function of this contract or library, usually a typo such as `sha265` for `sha256`.

The message suggests the closest builtin or function name when there is one.

Fix: use the suggested name, or declare the helper as a `private function`. A function of an imported library is called as `Library.name(...)`, and a static helper of an imported contract as `Contract.name(...)`. A helper body that is not `virtual` and replaces nothing stays in the file of its abstract contract, so a contract extending that one, other than a test contract, cannot call it unqualified; mark it `virtual` to call it there, or call a static one as `Contract.name(...)`. A private function that a tapscript of its contract tweaks a key to is inherited all the same.
