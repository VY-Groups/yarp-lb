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

    // Each role receives an independently generated credential. The caller
    // must publish it through protected storage and erase the returned buffer.
    internal static (byte[] Credential,string Salt,string Verifier) Create()
    {
        var random = RandomNumberGenerator.GetBytes(32);
        byte[]? credential = null, derived = null;
        try
        {
            credential = new byte[CredentialBytes];
            ReadOnlySpan<byte> hex = "0123456789abcdef"u8;
            for (int i=0;i<random.Length;i++)
            {
                credential[2*i]=hex[random[i] >> 4];
                credential[2*i+1]=hex[random[i] & 15];
            }
            var salt=RandomNumberGenerator.GetBytes(16);
            derived=Rfc2898DeriveBytes.Pbkdf2(credential,salt,Iterations,HashAlgorithmName.SHA256,32);
            var result=(credential,Convert.ToBase64String(salt),Convert.ToBase64String(derived));
            credential=null;
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(random);
            if(credential is not null) CryptographicOperations.ZeroMemory(credential);
            if(derived is not null) CryptographicOperations.ZeroMemory(derived);
        }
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
