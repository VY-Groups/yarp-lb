using System.IO.Compression;

// Only private, freshly created workspaces may be supplied by Setup. This
// extractor is not the release trust check: the independent verifier still
// checks both engines' signed inventories before any fixed-path publication.
internal static class EmbeddedPayload
{
    private const int MaxEntries=80000;
    private const long MaxFileBytes=2L*1024*1024*1024;
    private const long MaxBytes=16L*1024*1024*1024;
    private static bool Component(string s)
    {
        if(s.Length is <1 or >120||s is "." or ".."||s.EndsWith('.')||
            s.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c is not ('.' or '-' or '_' or '+')))return false;
        var stem=s.Split('.')[0].ToUpperInvariant();
        return stem is not ("CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$")&&
            !(stem.Length==4&&(stem.StartsWith("COM",StringComparison.Ordinal)||stem.StartsWith("LPT",StringComparison.Ordinal))&&char.IsAsciiDigit(stem[3]));
    }
    private static string ResolveContainedPath(string root,string relative)
    {
        var full=Path.GetFullPath(Path.Combine(root,relative.Replace('/',Path.DirectorySeparatorChar)));
        var prefix=Path.EndsInDirectorySeparator(root)?root:root+Path.DirectorySeparatorChar;
        var comparison=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        if(!full.StartsWith(prefix,comparison))
            throw new InvalidDataException("Embedded entry escaped extraction root.");
        return full;
    }
    internal static void Extract(Stream source,string destination)
    {
        var root=Path.GetFullPath(destination);
        if(!source.CanSeek||source.Length is <1 or >MaxFileBytes||
            Path.Exists(root)||new DirectoryInfo(root).LinkTarget is not null)
            throw new InvalidDataException("Invalid embedded payload workspace or archive.");
        using var zip=new ZipArchive(source,ZipArchiveMode.Read,leaveOpen:true);
        if(zip.Entries.Count is <2 or >MaxEntries)throw new InvalidDataException("Invalid embedded inventory size.");
        var entries=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var directories=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        var files=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total=0;
        foreach(var entry in zip.Entries)
        {
            var name=entry.FullName;
            var directory=name.EndsWith('/');
            if(directory)name=name[..^1];
            var parts=name.Split('/');
            if(parts.Length>32||parts[0] is not ("gateway" or "l4")||parts.Any(p=>!Component(p))||
                !entries.Add(name)||(!directory&&parts.Length<2))
                throw new InvalidDataException("Invalid or duplicate embedded payload path.");
            // Reject symlinks, special Unix file types and Windows reparse
            // attributes. ZIP metadata is never applied to extracted files.
            var attrs=unchecked((uint)entry.ExternalAttributes);
            var kind=(attrs>>16)&0xF000;
            if((attrs&(uint)(FileAttributes.ReparsePoint|FileAttributes.Device))!=0||
                kind!=0&&kind!=(directory?0x4000u:0x8000u))
                throw new InvalidDataException("Linked or special embedded entry.");
            for(int i=1;i<parts.Length+(directory?1:0);i++)
            {
                var parent=string.Join('/',parts.Take(i));
                if(files.Contains(parent))throw new InvalidDataException("File/directory collision.");
                if(directories.TryGetValue(parent,out var previous)&&previous!=parent)
                    throw new InvalidDataException("Case-colliding directory.");
                directories[parent]=parent;
                if(directories.Count>MaxEntries)throw new InvalidDataException("Directory bound exceeded.");
            }
            if(directory)
            {
                if(entry.Length!=0)throw new InvalidDataException("Nonempty directory entry.");
            }
            else
            {
                if(directories.ContainsKey(name)||!files.Add(name)||entry.Length<0||
                    entry.Length>MaxFileBytes||entry.Length>MaxBytes-total)
                    throw new InvalidDataException("Invalid embedded file or size.");
                total+=entry.Length;
            }
        }
        if(!directories.ContainsKey("gateway")||!directories.ContainsKey("l4")||
            files.Count==0||files.Count+directories.Count>MaxEntries)
            throw new InvalidDataException("Two complete engine inventories required.");
        Directory.CreateDirectory(root);
        foreach(var dir in directories.Values.OrderBy(x=>x.Count(c=>c=='/')))
            Directory.CreateDirectory(ResolveContainedPath(root,dir));
        var buffer=new byte[65536];
        foreach(var entry in zip.Entries.Where(e=>!e.FullName.EndsWith('/')))
        {
            var target=ResolveContainedPath(root,entry.FullName);
            using var input=entry.Open();
            using var output=new FileStream(target,FileMode.CreateNew,FileAccess.Write,FileShare.None);
            long remaining=entry.Length;
            while(remaining>0)
            {
                int count=input.Read(buffer,0,(int)Math.Min(remaining,buffer.Length));
                if(count==0)throw new EndOfStreamException("Embedded payload shortened.");
                output.Write(buffer,0,count);remaining-=count;
            }
            if(input.ReadByte()!=-1)throw new InvalidDataException("Embedded payload grew.");
            output.Flush(true);
        }
    }
}
