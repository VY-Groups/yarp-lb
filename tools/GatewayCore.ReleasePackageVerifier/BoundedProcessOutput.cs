using System.Text;

namespace GatewayCore.ReleasePackageVerifier;

internal readonly record struct BoundedOutput(string Text,bool Truncated);

internal static class BoundedProcessOutput
{
    internal static async Task<BoundedOutput> ReadAsync(StreamReader reader,int maxCharacters)
    {
        ArgumentNullException.ThrowIfNull(reader);
        if(maxCharacters<1)throw new ArgumentOutOfRangeException(nameof(maxCharacters));
        var buffer=new char[4096];
        var retained=new StringBuilder(Math.Min(maxCharacters,buffer.Length));
        var truncated=false;
        int count;
        while((count=await reader.ReadAsync(buffer.AsMemory(0,buffer.Length)).ConfigureAwait(false))!=0)
        {
            var available=maxCharacters-retained.Length;
            var keep=Math.Min(count,available);
            if(keep>0)retained.Append(buffer,0,keep);
            if(keep<count)truncated=true;
        }
        return new(retained.ToString(),truncated);
    }
}
