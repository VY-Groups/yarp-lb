// Exact finite diagnostic vocabulary; never forward command output or exception text.
internal static class BootIdentityDiagnostics
{
    internal static bool IsSafe(string line) =>
        System.Text.RegularExpressions.Regex.IsMatch(line,
            @"\AADC_BOOT_IDENTITY_QUERY_REFUSED attempt=[1-3] provider=(?:local-wmi|cim) reason=(?:invalid-output|command-refused|command-launch-refused|executable-unavailable|command-timeout|output-limit|permission-denied|query-unavailable|query-timeout|query-provider-failed|query-invalid-result|process-exit)\z",
            System.Text.RegularExpressions.RegexOptions.CultureInvariant);
}
