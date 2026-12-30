using System.Text;
using GatewayCore.Gslb.Contracts;

// Hosted-only fixture inputs. The executable fixture may live beneath a
// shared runner directory; approval pins must live in controller-private state.
internal static class AdcDeploymentFixturePins
{
    internal const string DirectoryName="ci-approval-pins";
    internal static string Read(string controllerDirectory,string name)
    {
        if(name is not ("deployment-approval.pin" or "deployment-quorum-authority-manifest.pin"))
            throw new InvalidDataException("Unknown fixture approval pin.");
        var directory=Path.Combine(controllerDirectory,DirectoryName);
        PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(controllerDirectory,"Disposable controller state");
        PrivateKeyFileSecurity.ValidateLinuxPrivateStateDirectory(directory,"Disposable controller approval pins");
        var raw=PrivateKeyFileSecurity.ReadPrivateFileBytes(Path.Combine(directory,name),
            "Disposable approved pin",64,requireSingleLink:true);
        if(raw.Length!=64||raw.Any(c=>c is not (>= (byte)'0' and <= (byte)'9' or >= (byte)'A' and <= (byte)'F')))
            throw new InvalidDataException("Expected exact uppercase fixture SHA-256 pin.");
        return Encoding.ASCII.GetString(raw);
    }
}
