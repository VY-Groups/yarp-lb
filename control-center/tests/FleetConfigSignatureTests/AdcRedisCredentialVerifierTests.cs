using System.Text;

internal static class AdcRedisCredentialVerifierTests
{
    internal static void Run()
    {
        const string importPin="pbkdf2-sha256$600000$000102030405060708090A0B0C0D0E0F$0508463BA67988389568133D009C58C082369829C81182F9ECEFD6CF19AEFBBF";
        var input=Encoding.ASCII.GetBytes("fixture-secret");
        if(!AdcPersistenceImportPin.IsSupported(importPin) ||
           AdcPersistenceImportPin.Resolve(importPin,input)!=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(input)))
            throw new InvalidOperationException("Persistence import pin vector differs.");
        Refuse(()=>AdcPersistenceImportPin.Resolve(importPin,Encoding.ASCII.GetBytes("changed")));
        Refuse(()=>AdcPersistenceImportPin.Resolve("pbkdf2-sha256$1$00$00",input));
        var legacyPin=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(input));
        if(AdcPersistenceImportPin.Resolve(legacyPin,input)!=legacyPin)
            throw new InvalidOperationException("Legacy persistence import pin differs.");
        Refuse(()=>AdcPersistenceImportPin.Resolve(legacyPin,Encoding.ASCII.GetBytes("changed")));
        // Public deterministic interoperability test vector; not an operational
        // Redis credential. PBKDF2-HMAC-SHA256, 600000 iterations, 32-byte output.
        const string salt = "AAECAwQFBgcICQoLDA0ODw==";
        const string verifier = "N7fxNUZaX5gIPwlIC8X1gh79/90VMryI78hFRm7AIQU=";
        var token = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("0123456789abcdef", 4)));
        var parsed = AdcRedisCredentialVerifier.Parse(salt, verifier);
        parsed.Verify(token);
        var changed = token.ToArray();
        changed[0] = (byte)'1';
        Refuse(() => parsed.Verify(changed));
        changed[0] = (byte)'A';
        Refuse(() => parsed.Verify(changed));
        changed[0] = (byte)' ';
        Refuse(() => parsed.Verify(changed));
        Refuse(() => parsed.Verify(token[..63]));
        Refuse(() => parsed.Verify(token.Concat(new byte[] { 10 }).ToArray()));
        Refuse(() => AdcRedisCredentialVerifier.Parse(null, verifier));
        Refuse(() => AdcRedisCredentialVerifier.Parse(salt, null));
        Refuse(() => AdcRedisCredentialVerifier.Parse("not-base64", verifier));
        Refuse(() => AdcRedisCredentialVerifier.Parse(salt, "not-base64"));
        Refuse(() => AdcRedisCredentialVerifier.Parse(Convert.ToBase64String(new byte[15]), verifier));
        Refuse(() => AdcRedisCredentialVerifier.Parse(salt, Convert.ToBase64String(new byte[31])));
        Refuse(() => AdcRedisCredentialVerifier.Parse(Convert.ToBase64String(new byte[16]), verifier).Verify(token));
        Refuse(() => AdcRedisCredentialVerifier.Parse(salt, Convert.ToBase64String(new byte[32])).Verify(token));
        var gateway=AdcRedisCredentialVerifier.Create();
        var l4=AdcRedisCredentialVerifier.Create();
        try
        {
            AdcRedisCredentialVerifier.Parse(gateway.Salt,gateway.Verifier).Verify(gateway.Credential);
            AdcRedisCredentialVerifier.Parse(l4.Salt,l4.Verifier).Verify(l4.Credential);
            Refuse(()=>AdcRedisCredentialVerifier.Parse(gateway.Salt,gateway.Verifier).Verify(l4.Credential));
            Refuse(()=>AdcRedisCredentialVerifier.Parse(l4.Salt,l4.Verifier).Verify(gateway.Credential));
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(gateway.Credential);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(l4.Credential);
        }
        // Managed settings cannot declare the split format until the signed
        // controller inventories, publishes and recovers the sidecar.
        void Managed(string json, string role = "l4") => AdcManagedPersistenceAuthority.RequireSupportedSettings(role,Encoding.UTF8.GetBytes(json));
        Managed("""{"fixtureRole":"l4"}""");
        Managed("""{"redisCredentialSaltBase64":null,"redisCredentialVerifierBase64":null}""");
        Refuse(() => Managed("""{"redisCredentialSaltBase64":"fixture"}"""));
        Refuse(() => Managed("""{"redisCredentialSaltBase64":null}""","gateway"));
        Refuse(() => Managed("""{"redisCredentialVerifierBase64":"fixture"}"""));
        Refuse(() => Managed("""{"RedisCredentialSaltBase64":"fixture","redisCredentialVerifierBase64":"fixture"}"""));
        Refuse(() => Managed("""{"RedisCredentialSaltBase64":null}"""));
        Refuse(() => Managed("""{"redisCredential\u0053altBase64":"fixture"}"""));
        Refuse(() => Managed("""{"fixtureRole":"l4","fixtureRole":"gateway"}"""));
        Refuse(() => Managed("[]"));
        Refuse(() => Managed("{"));
        Console.WriteLine("ADC_REDIS_CREDENTIAL_VERIFIER_CONTRACT_PASS");
    }

    private static void Refuse(Action test)
    {
        try { test(); }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException("Invalid Redis credential vector was accepted.");
    }
}
