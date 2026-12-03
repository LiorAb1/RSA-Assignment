// Basic RSA implementation and digital signature.
// Invalid input: computing methods return -1, checking methods return 0.

public class RSA {

    // Checks whether x is a prime number.
    private boolean isPrime(int x) {
        if (x < 2)
            return false;
        if (x % 2 == 0)
            return x == 2;

        for (long i = 3; i * i <= x; i += 2) {
            if (x % i == 0)
                return false;
        }

        return true;
    }

    // Calculates the GCD using the Euclidean algorithm.
    private long gcd(long a, long b) {
        while (b != 0) {
            long t = a % b;
            a = b;
            b = t;
        }

        return a;
    }

    // Calculates Euler's totient for n = p*q.
    private long phi(int p, int q) {
        return (p - 1L) * (q - 1L);
    }

    // Calculates modular exponentiation using Square-and-Multiply.
    private long modPow(long base, long exp, long n) {
        long result = 1;

        while (exp > 0) {
            if (exp % 2 == 1) {
                result = (result * base) % n;
            }

            base = (base * base) % n;
            exp = exp / 2;
        }

        return result;
    }

    // Calculates the modular inverse using the Extended Euclidean algorithm.
    private long modInverse(long e, long phi) {
        long oldR = e, r = phi;
        long oldS = 1, s = 0;

        while (r != 0) {
            long quotient = oldR / r;

            long tmp = oldR - quotient * r;
            oldR = r;
            r = tmp;

            tmp = oldS - quotient * s;
            oldS = s;
            s = tmp;
        }

        if (oldR != 1)
            return -1;

        return Math.floorMod(oldS, phi);
    }

    // Computes the hash function: H(m) = m mod s.
    private int hash(int m, int s) {
        return Math.floorMod(m, s);
    }

    // Validates RSA input parameters.
    private boolean isValidRsaInput(int value, int k, int n) {
        return n > 1 && k > 0 && value >= 0 && value < n;
    }

    // Returns 1 if the public key parameters are valid, 0 otherwise.
    public int checkPublicKey(int p, int q, int e) {
        if (!isPrime(p) || !isPrime(q) || p == q) {
            return 0;
        }

        if ((long) p * q > Integer.MAX_VALUE) {
            return 0;
        }

        long phi = phi(p, q);

        if (e <= 1 || e >= phi) {
            return 0;
        }

        return gcd(e, phi) == 1 ? 1 : 0;
    }

    // Calculates the private exponent d.
    public int calculatePrivateKey(int p, int q, int e) {
        if (checkPublicKey(p, q, e) == 0) {
            return -1;
        }

        long d = modInverse(e, phi(p, q));

        if (d <= 0 || d > Integer.MAX_VALUE) {
            return -1;
        }

        return (int) d;
    }

    // Encrypts a message using RSA (requires 0 <= m < n).
    public int encryptMessage(int m, int k, int n) {
        if (!isValidRsaInput(m, k, n)) {
            return -1;
        }

        return (int) modPow(m, k, n);
    }

    // Decrypts a ciphertext using RSA (requires 0 <= c < n).
    public int decryptMessage(int c, int k, int n) {
        if (!isValidRsaInput(c, k, n)) {
            return -1;
        }

        return (int) modPow(c, k, n);
    }

    // Creates a signature using the sender's private key (requires 0 < s <= n).
    public int createSignature(int m, int k, int n, int s) {
        if (m < 0 || n <= 1 || k <= 0 || s <= 0 || s > n) {
            return -1;
        }

        int h = hash(m, s);

        return encryptMessage(h, k, n);
    }

    // Verifies a signature using the sender's public key (requires 0 < s <= n).
    public int validateSignature(int signature, int m,
            int k, int n, int s) {
        if (m < 0 || n <= 1 || k <= 0 || s <= 0 || s > n
                || signature < 0 || signature >= n) {
            return 0;
        }

        int h1 = hash(m, s);
        int h2 = decryptMessage(signature, k, n);

        return h1 == h2 ? 1 : 0;
    }
}