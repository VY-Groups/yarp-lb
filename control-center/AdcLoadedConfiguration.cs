using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Json;

/// <summary>Deployment readiness describes the exact initial configuration
/// parsed by the gateway's JSON provider. Live reload continues to operate,
/// but cannot be reported as a verified native deployment startup.</summary>
internal sealed class AdcLoadedConfiguration : JsonConfigurationProvider
{
    internal sealed class Source : JsonConfigurationSource
    {
        internal AdcLoadedConfiguration? Provider { get; private set; }
        public override IConfigurationProvider Build(IConfigurationBuilder builder)
        {
            EnsureDefaults(builder);
            return Provider=new AdcLoadedConfiguration(this);
        }
    }

    private readonly object gate=new();
    private string? startupHash;
    private Dictionary<string,string?>? startupProxy;
    private bool invalidated;
    internal AdcLoadedConfiguration(JsonConfigurationSource source):base(source){}

    private static Dictionary<string,string?> Proxy(IConfiguration config)=>
        config.GetSection("ReverseProxy").AsEnumerable()
            .ToDictionary(x=>x.Key,x=>x.Value,StringComparer.OrdinalIgnoreCase);

    public override void Load(Stream stream)
    {
        using var bytes=new MemoryStream();
        stream.CopyTo(bytes);
        var snapshot=bytes.ToArray();
        lock(gate)
        {
            // A failed subsequent parse must also revoke prior evidence.
            if(startupHash is not null)invalidated=true;
            using var input=new MemoryStream(snapshot,writable:false);
            base.Load(input);
            if(startupHash is null && snapshot.Length is >=1 and <=262144)
            {
                startupHash=Convert.ToHexString(SHA256.HashData(snapshot));
                startupProxy=Proxy(new ConfigurationBuilder().AddInMemoryCollection(Data).Build());
            }
            else if(startupHash is null)invalidated=true;
        }
    }

    internal void Invalidate(){lock(gate)invalidated=true;}

    internal string? VerifiedStartupHash(IConfiguration effective,byte[] diskBytes)
    {
        lock(gate)
        {
            if(invalidated||startupHash is null||startupProxy is null||
                diskBytes.Length is <1 or >262144||
                !string.Equals(startupHash,Convert.ToHexString(SHA256.HashData(diskBytes)),StringComparison.Ordinal))
                return null;
            // Another source (environment, default appsettings, CLI, etc.)
            // must not contribute a different effective proxy configuration.
            var actual=Proxy(effective);
            if(actual.Count!=startupProxy.Count||
                startupProxy.Any(x=>!actual.TryGetValue(x.Key,out var value)||
                    !string.Equals(x.Value,value,StringComparison.Ordinal)))
                return null;
            return startupHash;
        }
    }
}
