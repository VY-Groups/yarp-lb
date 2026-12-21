using System.Security.Cryptography;

// Shared verification contract for the independently pinned split Redis
// credential settings. This does not open files, select a path, or authorize
// a managed transaction. Callers retain their existing ACL and lifecycle gates.
internal sealed class AdcRedisCredentialVerifier
{
    internal const int CredentialBytes = 64;
    private const int Iterations = 600_000;
    private readonly byte[] salt;
    private readonly byte[] expected;

    private AdcRedisCredentialVerifier(byte[] salt, byte[] expected)
    {
        this.salt = salt;
        this.expected = expected;
    }

    internal static AdcRedisCredentialVerifier Parse(string? saltBase64, string? verifierBase64)
    {
        if (saltBase64 is null || verifierBase64 is null)
            throw new InvalidDataException("Incomplete Redis credential verifier.");
        try
        {
            var salt = Convert.FromBase64String(saltBase64);
            var expected = Convert.FromBase64String(verifierBase64);
            if (salt.Length != 16 || expected.Length != 32)
                throw new InvalidDataException("Invalid Redis credential verifier length.");
            return new(salt, expected);
        }
        catch (FormatException)
        {
            throw new InvalidDataException("Invalid Redis credential verifier encoding.");
        }
    }

    internal void Verify(byte[] credential)
    {
        // Exactly 32 random bytes represented as 64 lower-case hexadecimal
        // ASCII characters. Never normalize whitespace or other encodings.
        if (credential.Length != CredentialBytes || credential.Any(c =>
            !(c >= (byte)'0' && c <= (byte)'9' || c >= (byte)'a' && c <= (byte)'f')))
            throw new InvalidDataException("Invalid Redis credential representation.");
        var derived = Rfc2898DeriveBytes.Pbkdf2(credential, salt, Iterations,
            HashAlgorithmName.SHA256, 32);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(derived, expected))
                throw new InvalidDataException("Redis credential verifier mismatch.");
        }
        finally { CryptographicOperations.ZeroMemory(derived); }
    }
}
