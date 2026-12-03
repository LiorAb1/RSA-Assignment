# RSA and Digital Signature – Java Implementation

Software Systems Security – Assignment 1 (Cryptography), **Question 3**.

A basic implementation of the RSA algorithm (Part A) and an RSA-based digital signature (Part B), following the public-key signature scheme from Question 2a (diagram _b_).

## Files

| File            | Description                                                                       |
| --------------- | --------------------------------------------------------------------------------- |
| `src/RSA.java`  | The `RSA` class with the six public methods required by the assignment            |
| `src/Main.java` | Test program: valid input, invalid input, security limitations and overflow cases |

## Requirements

- Java 8 or later (tested with JDK 21).
- No external libraries required.

## How to Run

From the project root directory:

```bash
cd src
javac RSA.java Main.java
java Main
```

Expected output (all tests pass):

```text
Passed: 35, Failed: 0
```

## Part A – Basic RSA

| Method                                         | Description                                                                                                                                                                          |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `int checkPublicKey(int p, int q, int e)`      | Returns `1` if `e` is a valid public exponent for `p`, `q`; otherwise `0`. Checks: `p`, `q` are distinct primes, `n = p*q` fits in an `int`, `1 < e < φ(n)`, and `gcd(e, φ(n)) = 1`. |
| `int calculatePrivateKey(int p, int q, int e)` | Returns `d` such that `e·d ≡ 1 (mod φ(n))`, using the Extended Euclidean algorithm. Returns `-1` if the key is invalid.                                                              |
| `int encryptMessage(int m, int k, int n)`      | Returns `C = m^k mod n` (normally `k = e`, the recipient's public key).                                                                                                              |
| `int decryptMessage(int c, int k, int n)`      | Returns `M = c^k mod n` (normally `k = d`, the recipient's private key).                                                                                                             |

Where `φ(n) = (p − 1)(q − 1)`.

**Why it works:** Since `e·d ≡ 1 (mod φ(n))` and `p`, `q` are distinct primes, we get `(m^e)^d ≡ m (mod n)`, so decryption recovers the original message.

## Part B – Digital Signature

The hash function, as defined in the assignment, is `H(m) = m mod s`.

| Method                                                             | Description                                                                                                                                                     |
| ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `int createSignature(int m, int k, int n, int s)`                  | Computes `h = m mod s` and applies RSA using the **sender's private key**: `sig = h^d mod n` (`k = d`).                                                         |
| `int validateSignature(int signature, int m, int k, int n, int s)` | Recovers the hash from the signature using the **sender's public key** (`k = e`), recomputes `m mod s`, and compares. Returns `1` if they match, otherwise `0`. |

The signature is created using the sender's private key and verified using the corresponding public key. If the recovered hash differs from the computed hash, verification fails. However, the weak hash function and the use of textbook RSA without padding allow certain modified messages and forged signatures to pass verification (see [Security Limitations](#security-limitations)).

## Implementation Notes

- **Modular exponentiation – Square-and-Multiply.** `m^k` is never computed in full, since it could exceed the available integer range. The result is reduced `mod n` at every step, in `O(log k)` iterations.
- **Overflow prevention.** Inputs and outputs are `int` (as required), but internal calculations use `long`, since the product of two numbers smaller than `n` may exceed the `int` range.
- **Hash without overflow.** `Math.floorMod(m, s)` is used instead of `((m % s) + s) % s`, which may overflow when `s > Integer.MAX_VALUE / 2`.
- **Safe `long` → `int` conversion.** `calculatePrivateKey` verifies that `d` fits in an `int` before casting.

## Input Validation and Assumptions

Invalid input is handled using return values rather than exceptions:

- **Computing methods** (`calculatePrivateKey`, `encryptMessage`, `decryptMessage`, `createSignature`) return `-1`. This value can never be a valid result, since valid results are always in the range `[0, n)`.
- **Checking methods** (`checkPublicKey`, `validateSignature`) return `0`.

Design assumptions and constraints used in this implementation:

| Assumption                                                  | Reason                                                                                                                                         |
| ----------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `p` and `q` are distinct primes                             | Required for the RSA construction and the totient formula used in this implementation                                                          |
| `n > 1`, key `k > 0`                                        | A valid RSA modulus must be greater than 1, and the exponent must be positive                                                                  |
| `0 <= m < n` for encryption and `0 <= c < n` for decryption | RSA operates on values in the range `[0, n)`; larger values are rejected instead of being silently reduced                                     |
| Messages are non-negative                                   | RSA operates on non-negative integer representatives; this implementation also restricts the original signature message to non-negative values |
| `0 < s <= n` in signatures                                  | Guarantees every possible hash value (`0 … s−1`) is smaller than `n`                                                                           |
| `p * q <= Integer.MAX_VALUE`                                | Otherwise `n` cannot be passed to the methods as an `int`                                                                                      |

The assignment specifies the method signatures but does not explicitly define all input validation rules or error return values. These were selected as part of the implementation.

## Tests

`Main.java` runs 35 tests. Each line prints the actual result and `OK` / `FAIL`.

| Group                                 | What is tested                                                                                      |
| ------------------------------------- | --------------------------------------------------------------------------------------------------- |
| Part A: valid input                   | Textbook example `p=17, q=11, e=7` → `n=187, d=23`; `88` encrypts to `11` and decrypts back to `88` |
| Part A: invalid public key            | `gcd(e, φ) ≠ 1`, non-prime `p`, `p = q`, `e ≥ φ`, `e ≤ 1`, `n` exceeds `int`                        |
| Part A: invalid encrypt/decrypt input | `n = 0`, `n = 1`, negative or zero exponent, `m < 0`, `m ≥ n`, `c ≥ n`                              |
| Part B: digital signature             | Signature calculation, valid signature acceptance, tampered message and wrong signature rejection   |
| Part B: security limitations          | Demonstrates known weaknesses (see below)                                                           |
| Part B: invalid signature input       | `s = 0`, `s > n`, `m < 0`, `n = 0`, signature out of range                                          |
| Large numbers                         | `n ≈ 2.1 × 10⁹` (close to the `int` limit) and a hash modulus `s = 2 × 10⁹`                         |

Sample output:

```text
=== Part A: valid input ===
checkPublicKey(17,11,7)                       = 1            OK
calculatePrivateKey(17,11,7)                  = 23           OK
encryptMessage(88,7,187)                      = 11           OK
decryptMessage(11,23,187)                     = 88           OK
```

All 35 tests passed successfully when executed with JDK 21.

## Security Limitations

The tests in the **"security limitations"** group print `OK` because the attack **succeeds**. They intentionally demonstrate known weaknesses of this scheme and are not bugs in the implementation.

1. **Weak hash function (`m mod s`).** Collisions are trivial to find: any valid message `m + t·s`, for an integer `t`, has the same hash as `m`. For example, with `s = 100`, the signature of `12345` is also valid for `12445`. A real system uses a cryptographic hash function such as SHA-256.

2. **Textbook RSA without padding.** Since `0^d = 0` and `1^d = 1` for positive `d`, any message whose hash is `0` or `1` (e.g. `12300` or `12301` with `s = 100`) has the signature `0` or `1`. An attacker can forge it without the private key. Real systems use secure signature schemes such as RSA-PSS.

3. **Small key sizes.** Keys are limited to `int`, so `n` can be factored easily. Modern RSA implementations typically use keys of at least 2048 bits.

This implementation is intended for educational purposes only and is not suitable for real-world cryptographic applications.
