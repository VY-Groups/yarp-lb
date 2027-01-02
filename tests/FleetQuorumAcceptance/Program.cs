// Actual separate processes against disposable real three-member Raft.
if(args.Length==1&&args[0]=="--vip-fence-contract")
{
    await VipFenceContractTests.Run();
    return 0;
}
if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")=="true" && args.Length>0 && args[0]=="--vip-owner")
    return await VipOwnershipCommand.Run(args);
if(args is ["--deployment-authorized",var config,var operation,var transaction,var minimum] &&
   Environment.GetEnvironmentVariable("GITHUB_ACTIONS")=="true" &&
   Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")=="github-hosted" &&
   long.TryParse(minimum,out var requiredEpoch))
{
    try
    {
        var options=new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)
            {UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow};
        var settings=System.Text.Json.JsonSerializer.Deserialize<FleetQuorum.Settings>(File.ReadAllBytes(config),options)
            ??throw new InvalidDataException();
        // The hosted fixture credential arrives only on a private pipe.
        // Bound the complete input and do not write it to a second file.
        using var input=Console.OpenStandardInput();
        var raw=new byte[1025];
        var size=input.ReadAtLeast(raw,raw.Length,false);
        if(size is <=0 or >1024)throw new InvalidDataException();
        using var auth=System.Text.Json.JsonDocument.Parse(raw.AsMemory(0,size));
        var access=FleetQuorum.DeploymentAccess.Create(settings.Scope,auth.RootElement.GetProperty("access").GetString()!,
            auth.RootElement.GetProperty("password").GetString()!);
        using var quorum=FleetQuorum.OpenDeploymentAuthorized(settings,settings.Scope,access);
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(75));
        switch(operation)
        {
            case "verify":await quorum.VerifyAvailability(timeout.Token);break;
            case "acquire":Console.WriteLine((await quorum.Acquire(transaction,requiredEpoch,timeout.Token)).Epoch);break;
            case "assert":await quorum.Assert(transaction,requiredEpoch,timeout.Token);break;
            case "recover":Console.WriteLine(await quorum.RecoverOwnEpoch(transaction,timeout.Token));break;
            case "release":await quorum.Release(transaction,requiredEpoch,"rolled-back",timeout.Token);break;
            case "wrong-outcome":await quorum.Release(transaction,requiredEpoch,"activated",timeout.Token);break;
            default:return 2;
        }
        return 0;
    }
    catch(Exception e){Console.Error.WriteLine("Deployment authority refused: "+e.GetType().Name);return 1;}
}
if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" || args.Length!=4 ||
   !long.TryParse(args[3],out var epoch))return 2;
try
{
    if(args[0]=="vip-check")
    {
        using var vip=FleetQuorum.OpenVip(args[1],args[2]);
        return await vip.IsVipOwner(epoch,CancellationToken.None)?0:1;
    }
    using var quorum=FleetQuorum.Open(args[1],args[0]!="assert")??throw new InvalidOperationException();
    if(args[0]=="acquire")Console.WriteLine((await quorum.Acquire(args[2],epoch)).Epoch);
    else if(args[0]=="assert")await quorum.Assert(args[2],epoch);
    else if(args[0]=="release")await quorum.Release(args[2],epoch,"rolled-back");
    else if(args[0]=="wrong-outcome")await quorum.Release(args[2],epoch,"activated");
    else return 2;
    return 0;
}
catch(Exception e){Console.Error.WriteLine("Quorum rejected: "+e.GetType().Name);return 1;}
