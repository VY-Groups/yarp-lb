using System.Security.Cryptography;

// Import pins are independently approved via the manifest SHA256. The
// salted format avoids publishing fast hashes of credential-bearing inputs.
// Existing manifests remain readable for interrupted and legacy imports.
internal static class AdcPersistenceImportPin
{
    private const int Iterations = 600_000;

    private static bool Parse(string? pin, out byte[] salt, out byte[] expected)
    {
        salt=Array.Empty<byte>();
        expected=Array.Empty<byte>();
        if(pin is null) return false;
        var parts=pin.Split('$');
        if(parts.Length!=4 || parts[0]!="pbkdf2-sha256" || parts[1]!="600000" ||
           parts[2].Length!=32 || !parts[2].All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F') ||
           !FleetRolloutJournal.IsDigest(parts[3])) return false;
        salt=Convert.FromHexString(parts[2]);
        expected=Convert.FromHexString(parts[3]);
        return true;
    }

    internal static bool IsSupported(string? pin) =>
        FleetRolloutJournal.IsDigest(pin) || Parse(pin,out _,out _);

    internal static string Resolve(string pin, byte[] input)
    {
        if(FleetRolloutJournal.IsDigest(pin))
        {
            var digest=SHA256.HashData(input);
            try
            {
                if(!CryptographicOperations.FixedTimeEquals(digest,Convert.FromHexString(pin)))
                    throw new InvalidDataException("Unapproved persistence input.");
                return Convert.ToHexString(digest);
            }
            finally { CryptographicOperations.ZeroMemory(digest); }
        }
        if(!Parse(pin,out var salt,out var expected))
            throw new InvalidDataException("Invalid persistence import pin.");
        var derived=Rfc2898DeriveBytes.Pbkdf2(input,salt,Iterations,HashAlgorithmName.SHA256,32);
        try
        {
            if(!CryptographicOperations.FixedTimeEquals(derived,expected))
                throw new InvalidDataException("Unapproved persistence input.");
            return Convert.ToHexString(SHA256.HashData(input));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
            CryptographicOperations.ZeroMemory(expected);
        }
    }
}
