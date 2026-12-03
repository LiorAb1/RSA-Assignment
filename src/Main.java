// Test program for the RSA class.

public class Main {

    private static int passed = 0, failed = 0;

    // Compares the actual result with the expected result.
    private static void check(String name, int actual, int expected) {
        boolean ok = actual == expected;

        if (ok) {
            passed++;
        } else {
            failed++;
        }

        System.out.printf("%-45s = %-12d %s%n", name, actual,
                ok ? "OK" : "FAIL (expected " + expected + ")");
    }

    public static void main(String[] args) {
        RSA rsa = new RSA();

        // RSA example: p=17, q=11, e=7, n=187, phi=160, d=23.
        int p = 17, q = 11, e = 7, n = p * q;

        System.out.println("=== Part A: valid input ===");

        check("checkPublicKey(17,11,7)",
                rsa.checkPublicKey(p, q, e), 1);

        int d = rsa.calculatePrivateKey(p, q, e);
        check("calculatePrivateKey(17,11,7)", d, 23);

        int c = rsa.encryptMessage(88, e, n);
        check("encryptMessage(88,7,187)", c, 11);

        check("decryptMessage(11,23,187)",
                rsa.decryptMessage(c, d, n), 88);

        System.out.println("\n=== Part A: invalid public key ===");

        check("checkPublicKey(17,11,10) gcd!=1",
                rsa.checkPublicKey(p, q, 10), 0);

        check("checkPublicKey(15,11,7) not prime",
                rsa.checkPublicKey(15, q, e), 0);

        check("checkPublicKey(11,11,7) p==q",
                rsa.checkPublicKey(11, 11, e), 0);

        check("checkPublicKey(17,11,161) e>=phi",
                rsa.checkPublicKey(p, q, 161), 0);

        check("checkPublicKey(17,11,1) e<=1",
                rsa.checkPublicKey(p, q, 1), 0);

        check("checkPublicKey(65521,65519,17) n>int",
                rsa.checkPublicKey(65521, 65519, 17), 0);

        check("calculatePrivateKey(17,11,10) invalid",
                rsa.calculatePrivateKey(p, q, 10), -1);

        System.out.println("\n=== Part A: invalid encrypt/decrypt input ===");

        check("encryptMessage(88,7,0) n=0",
                rsa.encryptMessage(88, e, 0), -1);

        check("encryptMessage(88,7,1) n=1",
                rsa.encryptMessage(88, e, 1), -1);

        check("encryptMessage(88,-3,187) exp<0",
                rsa.encryptMessage(88, -3, n), -1);

        check("encryptMessage(5,0,187) exp=0",
                rsa.encryptMessage(5, 0, n), -1);

        check("encryptMessage(-5,7,187) m<0",
                rsa.encryptMessage(-5, e, n), -1);

        check("encryptMessage(200,7,187) m>=n",
                rsa.encryptMessage(200, e, n), -1);

        check("decryptMessage(187,23,187) c>=n",
                rsa.decryptMessage(n, d, n), -1);

        System.out.println("\n=== Part B: digital signature ===");

        int s = 100, msg = 12345;
        int sig = rsa.createSignature(msg, d, n, s);

        check("createSignature(12345,23,187,100)",
                sig, 122);

        check("validate(original)",
                rsa.validateSignature(sig, msg, e, n, s), 1);

        check("validate(tampered msg 12346)",
                rsa.validateSignature(sig, 12346, e, n, s), 0);

        check("validate(wrong signature)",
                rsa.validateSignature(sig + 1, msg, e, n, s), 0);

        System.out.println("\n=== Part B: security limitations ===");

        // Different messages with the same hash.
        check("validate(collision 12445) [weak hash]",
                rsa.validateSignature(sig, 12445, e, n, s), 1);

        // Hash values 0 and 1 allow predictable signatures.
        check("validate forged signature 0",
                rsa.validateSignature(0, 12300, e, n, s), 1);

        check("validate forged signature 1",
                rsa.validateSignature(1, 12301, e, n, s), 1);

        System.out.println("\n=== Part B: invalid signature input ===");

        check("createSignature s=0",
                rsa.createSignature(msg, d, n, 0), -1);

        check("createSignature s>n",
                rsa.createSignature(msg, d, n, 500), -1);

        check("createSignature m<0",
                rsa.createSignature(-1, d, n, s), -1);

        check("createSignature n=0",
                rsa.createSignature(msg, d, 0, s), -1);

        check("validateSignature s=0",
                rsa.validateSignature(sig, msg, e, n, 0), 0);

        check("validateSignature signature<0",
                rsa.validateSignature(-1, msg, e, n, s), 0);

        check("validateSignature signature>=n",
                rsa.validateSignature(n, msg, e, n, s), 0);

        System.out.println("\n=== Large numbers (overflow checks) ===");

        int P = 46337, Q = 46327, E = 65537, N = P * Q;
        int D = rsa.calculatePrivateKey(P, Q, E);
        int M = 1234567890;

        check("decrypt(encrypt(1234567890)) large n",
                rsa.decryptMessage(
                        rsa.encryptMessage(M, E, N), D, N),
                M);

        // Tests large hash parameters without integer overflow.
        int bigS = 2_000_000_000;
        int bigM = 1_500_000_000;
        int bigSig = rsa.createSignature(bigM, D, N, bigS);

        check("validate signature with large s",
                rsa.validateSignature(bigSig, bigM, E, N, bigS), 1);

        check("validate tampered with large s",
                rsa.validateSignature(bigSig, bigM + 1, E, N, bigS), 0);

        System.out.println("\nPassed: " + passed + ", Failed: " + failed);
    }
}