using System.Text;
using GatewayCore.ReleasePackageVerifier;

static async Task<(string Text,bool Truncated)> Capture(string value,int limit)
{
    await using var input=new MemoryStream(Encoding.UTF8.GetBytes(value));
    using var reader=new StreamReader(input,Encoding.UTF8);
    var captured=await BoundedProcessOutput.ReadAsync(reader,limit);
    return(captured.Text,captured.Truncated);
}
var shortText="ADC_TWO_VERSION_UPGRADE_ROLLEDBACK";
var shortResult=await Capture(shortText,8192);
if(shortResult.Text!=shortText||shortResult.Truncated)throw new Exception("Short worker marker changed.");
var verbose=new string('x',100_000);
var limited=await Capture(verbose,8192);
if(limited.Text!=verbose[..8192]||!limited.Truncated)throw new Exception("Oversized stdout was not bounded.");
var stderr=await Capture(verbose,65_536);
if(stderr.Text!=verbose[..65_536]||!stderr.Truncated)throw new Exception("Oversized diagnostics were not bounded.");
Console.WriteLine("ADC_RELEASE_VERIFIER_BOUNDED_OUTPUT_PASS");
