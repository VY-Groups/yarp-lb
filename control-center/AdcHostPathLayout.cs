/// <summary>Separates transaction snapshots and protected control inputs from
/// files which the coordinator is allowed to overwrite. This is a lexical
/// canonical-path check, not a replacement for no-follow, single-link,
/// ownership and ACL checks on the actual protected files.</summary>
internal static class AdcHostPathLayout
{
    internal static void Validate(string[] active,string[] candidate,IEnumerable<string> inputs,
        IEnumerable<string> stateDirectories,bool persistence=false,bool splitCredentials=false)
    {
        var comparer=OperatingSystem.IsWindows()?StringComparer.OrdinalIgnoreCase:StringComparer.Ordinal;
        var comparison=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        static string Canonical(string path)
        {
            if(string.IsNullOrWhiteSpace(path)||!Path.IsPathFullyQualified(path))
                throw new InvalidDataException("Absolute protected ADC paths required.");
            // Reject alternate Windows namespaces and NTFS alternate streams.
            // Normal local drive paths and ordinary UNC paths retain the OS
            // canonicalization; the private directory check still applies.
            if(OperatingSystem.IsWindows())
            {
                if(path.StartsWith(@"\\?\",StringComparison.Ordinal)||
                    path.StartsWith(@"\\.\",StringComparison.Ordinal)||
                    path[(Path.GetPathRoot(path)?.Length??0)..].Contains(':'))
                    throw new InvalidDataException("Unsupported ADC file namespace or stream.");
                foreach(var part in path[(Path.GetPathRoot(path)?.Length??0)..].Split(
                    new[]{'\\','/'},StringSplitOptions.RemoveEmptyEntries))
                    if(part!="."&&part!=".."&&(part.EndsWith('.')||part.EndsWith(' ')))
                        throw new InvalidDataException("Ambiguous Windows ADC path component.");
            }
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }
        bool Contains(string directory,string file)
        {
            var prefix=Path.EndsInDirectorySeparator(directory)?directory:directory+Path.DirectorySeparatorChar;
            return comparer.Equals(directory,file)||file.StartsWith(prefix,comparison);
        }
        if((splitCredentials&&!persistence)||active.Length!=(splitCredentials?10:persistence?8:4)||
           candidate.Length!=(splitCredentials?8:persistence?6:4))
            throw new InvalidDataException("Exact active and candidate snapshot paths required.");
        var snapshots=active.Concat(candidate).Select(Canonical).ToArray();
        if(snapshots.Distinct(comparer).Count()!=snapshots.Length)
            throw new InvalidDataException("Active and candidate ADC snapshot paths must be distinct.");
        var protectedInputs=inputs.Select(Canonical).Distinct(comparer).ToArray();
        if(snapshots.Intersect(protectedInputs,comparer).Any())
            throw new InvalidDataException("ADC snapshot path overlaps a protected operator input.");
        var directories=stateDirectories.Select(Canonical).Distinct(comparer).ToArray();
        if(directories.Length==0||directories.Any(d=>snapshots.Concat(protectedInputs).Any(f=>Contains(d,f)||Contains(f,d))))
            throw new InvalidDataException("ADC journal, lock and backup directories must not overlap snapshot or operator input paths.");
    }
}
