using System.IO.Compression;

var root=Path.Combine(Path.GetTempPath(),"adc-archive-"+Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    MemoryStream Archive(params (string Name,string Content,int? Attributes)[] rows)
    {
        var stream=new MemoryStream();
        using(var zip=new ZipArchive(stream,ZipArchiveMode.Create,true))
            foreach(var row in rows)
            {
                var entry=zip.CreateEntry(row.Name);
                if(row.Attributes is int value)entry.ExternalAttributes=value;
                using var output=new StreamWriter(entry.Open());
                output.Write(row.Content);
            }
        stream.Position=0;return stream;
    }
    (string,string,int?)[] baseline=[("gateway/app.dll","gateway",null),("l4/app.dll","l4",null)];
    void Reject(string label,params (string,string,int?)[] extras)
    {
        var path=Path.Combine(root,label);
        using var stream=Archive([..baseline,..extras]);
        try{EmbeddedPayload.Extract(stream,path);throw new Exception("Unexpected success: "+label);}
        catch(InvalidDataException){}
        if(Directory.Exists(path)||File.Exists(Path.Combine(root,"escaped.dll")))
            throw new Exception("Malformed archive wrote files: "+label);
        Console.WriteLine("PASS "+label);
    }
    Reject("traversal",("gateway/../../escaped.dll","bad",null));
    Reject("nested-traversal",("gateway/nested/../../escaped.dll","bad",null));
    Reject("drive-rooted",("gateway/C:/escaped.dll","bad",null));
    Reject("rooted",("/gateway/extra.dll","bad",null));
    Reject("backslash",(@"gateway\..\escaped.dll","bad",null));
    Reject("ads",("gateway/app.dll:stream","bad",null));
    Reject("reserved",("gateway/COM1.dll","bad",null));
    Reject("trailing-dot",("gateway/a.","bad",null));
    Reject("duplicate",("gateway/app.dll","bad",null));
    Reject("case-collision",("gateway/App.dll","bad",null));
    Reject("directory-collision",("gateway/app.dll/a.dll","bad",null));
    Reject("directory-case-collision",("gateway/Dir/a.dll","x",null),("gateway/dir/b.dll","y",null));
    Reject("link",("gateway/sym.dll","bad",unchecked((int)0xA0000000u)));
    Reject("reparse",("gateway/reparse.dll","bad",0x400));
    Reject("extra-root",("other/app.dll","bad",null));
    Reject("directory-data",("gateway/dir/","bad",null));
    Reject("excess-depth",("gateway/"+string.Join('/',Enumerable.Repeat("d",33))+"/a.dll","bad",null));
    var valid=Path.Combine(root,"valid");
    using(var stream=Archive([..baseline,("gateway/nested/","",0x10),("gateway/nested/lib.dll","nested",null)]))
        EmbeddedPayload.Extract(stream,valid);
    if(File.ReadAllText(Path.Combine(valid,"gateway","app.dll"))!="gateway"||
        File.ReadAllText(Path.Combine(valid,"l4","app.dll"))!="l4"||
        File.ReadAllText(Path.Combine(valid,"gateway","nested","lib.dll"))!="nested")
        throw new Exception("Extracted bytes differ.");
    using(var replay=Archive(baseline))
    {
        try{EmbeddedPayload.Extract(replay,valid);throw new Exception("Existing destination overwritten.");}
        catch(InvalidDataException){}
    }
    foreach(var reason in new[]{"invalid-output","command-refused","command-launch-refused","executable-unavailable","command-timeout","output-limit","permission-denied","query-unavailable","query-timeout","query-provider-failed","query-invalid-result","process-exit"})
        foreach(var provider in new[]{"local-wmi","cim"})
            for(int attempt=1;attempt<=3;attempt++)
                if(!BootIdentityDiagnostics.IsSafe($"ADC_BOOT_IDENTITY_QUERY_REFUSED attempt={attempt} provider={provider} reason={reason}"))
                    throw new Exception("Safe boot-query diagnostic was lost.");
    foreach(var unsafeLine in new[]{"ADC_BOOT_IDENTITY_QUERY_REFUSED attempt=0 provider=cim reason=invalid-output",
        "ADC_BOOT_IDENTITY_QUERY_REFUSED attempt=4 provider=cim reason=invalid-output",
        "ADC_BOOT_IDENTITY_QUERY_REFUSED attempt=1 provider=remote reason=invalid-output",
        "ADC_BOOT_IDENTITY_QUERY_REFUSED attempt=1 provider=cim reason=other",
        "ADC_BOOT_IDENTITY_QUERY_REFUSED attempt=1 provider=cim reason=command-refused secret=fixture",
        "ADC_BOOT_IDENTITY_QUERY_REFUSED attempt=1 provider=cim reason=command-refused\n",
        "prefix ADC_BOOT_IDENTITY_QUERY_REFUSED attempt=1 provider=cim reason=command-refused"})
        if(BootIdentityDiagnostics.IsSafe(unsafeLine))throw new Exception("Unapproved diagnostic was relayed.");
    Console.WriteLine("ADC_BOOT_IDENTITY_DIAGNOSTIC_ALLOWLIST_PASS");
    Console.WriteLine("ADC_EMBEDDED_SETUP_ARCHIVE_BOUNDS_PASS");
}
finally{Directory.Delete(root,true);}
