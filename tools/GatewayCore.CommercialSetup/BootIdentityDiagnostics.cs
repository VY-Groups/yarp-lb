// Exact finite diagnostic vocabulary; never forward command output or exception text.
internal static class BootIdentityDiagnostics
{
    internal static bool IsSafe(string line) =>
        System.Text.RegularExpressions.Regex.IsMatch(line,
            @"\AADC_BOOT_IDENTITY_QUERY_REFUSED attempt=[1-3] reason=(?:invalid-output|command-refused|command-launch-refused)\z",
            System.Text.RegularExpressions.RegexOptions.CultureInvariant);
}
