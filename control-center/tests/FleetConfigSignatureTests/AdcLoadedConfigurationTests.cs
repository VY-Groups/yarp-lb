using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;

internal static class AdcLoadedConfigurationTests
{
    internal static void Run()
    {
        static void Must(bool ok,string label)
        {if(!ok)throw new Exception("FAIL: "+label);Console.WriteLine("PASS: "+label);}
        var before=Encoding.UTF8.GetBytes("{\"ReverseProxy\":{\"Routes\":{\"r\":{\"ClusterId\":\"a\"}}}}");
        var after=Encoding.UTF8.GetBytes("{\"ReverseProxy\":{\"Routes\":{\"r\":{\"ClusterId\":\"b\"}}}}");
        IConfiguration Effective(byte[] data)=>new ConfigurationBuilder().AddJsonStream(new MemoryStream(data)).Build();
        var provider=new AdcLoadedConfiguration(new AdcLoadedConfiguration.Source());
        provider.Load(new MemoryStream(before));
        var digest=Convert.ToHexString(SHA256.HashData(before));
        Must(provider.VerifiedStartupHash(Effective(before),before)==digest,"loaded exact JSON provider bytes establish startup evidence");
        Must(provider.VerifiedStartupHash(Effective(before),after) is null,"changed disk bytes cannot impersonate loaded configuration");
        Must(provider.VerifiedStartupHash(Effective(after),before) is null,"effective proxy override cannot impersonate startup");
        provider.Load(new MemoryStream(after));
        Must(provider.VerifiedStartupHash(Effective(after),after) is null,"reload cannot impersonate new startup");
        Must(provider.VerifiedStartupHash(Effective(before),before) is null,"restored disk bytes do not restore invalidated startup evidence");
        var fresh=new AdcLoadedConfiguration(new AdcLoadedConfiguration.Source());
        fresh.Load(new MemoryStream(after));
        Must(fresh.VerifiedStartupHash(Effective(after),after)==Convert.ToHexString(SHA256.HashData(after)),"new process can establish candidate startup evidence");
        fresh.Invalidate();
        Must(fresh.VerifiedStartupHash(Effective(after),after) is null,"external configuration reload invalidates startup evidence");
    }
}
