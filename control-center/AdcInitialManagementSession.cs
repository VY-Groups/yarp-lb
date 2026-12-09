using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

// Initial activation only. Uses existing isolated pinned mTLS management
// APIs, real authentication, CSRF and an independently acknowledged policy
// revision. No synthetic authentication ticket or OTP/SSO bypass.
// A definitive refusal from the pinned management endpoint is not a
// startup readiness retry. Propagate it to the activation coordinator,
// which must restore the stopped baseline under the original fence.
internal sealed class AdcInitialManagementRefusal : Exception
{
    internal AdcInitialManagementRefusal() : base("Pinned initial management approval refused.") {}
}

internal sealed class AdcInitialManagementSession
{
    internal sealed record ApprovedInput(string Username,string Password,string Email,string PrivacyVersion);
    private readonly Func<ApprovedInput> load;
    private (string Session,string Privacy)? cached;
    internal AdcInitialManagementSession(Func<ApprovedInput> load)=>this.load=load;
    internal async Task<(string Session,string Privacy)> GetAsync(Uri target,
        Func<CookieContainer?,SocketsHttpHandler> create,CancellationToken cancellationToken)
    {
        if(cached is { } value)return value;
        var approved=load();
        if(approved.Username is not {Length:>=3 and <=40}||approved.Password is not {Length:>=16 and <=256}||
            approved.Email is not {Length:>0 and <=254}||!FleetRolloutJournal.IsDigest(approved.PrivacyVersion))
            throw new InvalidDataException("Invalid protected first-run input.");
        var cookies=new CookieContainer();
        using var handler=create(cookies);
        using var http=new HttpClient(handler){Timeout=Timeout.InfiniteTimeSpan};
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var token=deadline.Token;
        async Task<JsonElement> Call(HttpMethod method,string path,object? body=null,string? csrf=null)
        {
            using var request=new HttpRequestMessage(method,new Uri(target,path))
            {Version=HttpVersion.Version11,VersionPolicy=HttpVersionPolicy.RequestVersionExact};
            if(body is not null)request.Content=JsonContent.Create(body);
            if(csrf is not null)request.Headers.Add("X-CSRF-Token",csrf);
            request.Headers.CacheControl=new System.Net.Http.Headers.CacheControlHeaderValue{NoCache=true,NoStore=true};
            using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,token);
            if(response.StatusCode!=HttpStatusCode.OK||response.Content.Headers.ContentType?.MediaType!="application/json"||
                response.Content.Headers.ContentLength>32768)
                throw new InvalidDataException("Initial management operation refused.");
            using var stream=await response.Content.ReadAsStreamAsync(token);
            var bytes=new byte[32769];var offset=0;
            while(offset<bytes.Length)
            {
                int count=await stream.ReadAsync(bytes.AsMemory(offset),token);
                if(count==0)
                {
                    using var json=JsonDocument.Parse(bytes.AsMemory(0,offset));
                    return json.RootElement.Clone();
                }
                offset+=count;
            }
            throw new InvalidDataException("Initial management response too large.");
        }
        var session=await Call(HttpMethod.Get,"/admin/api/session");
        if(!session.TryGetProperty("initialized",out var initialized)||initialized.ValueKind is not (JsonValueKind.True or JsonValueKind.False)||
            !session.TryGetProperty("privacyVersion",out var version)||version.ValueKind!=JsonValueKind.String)
            throw new InvalidDataException("Management state or privacy revision unavailable.");
        if(version.GetString()!=approved.PrivacyVersion)
        {
            Console.Error.WriteLine("ADC_INITIAL_STAGE privacy-version-refused");
            throw new AdcInitialManagementRefusal();
        }
        // Never create a second account. Existing installations must
        // authenticate with their real password and current auth requirements.
        var result=await Call(HttpMethod.Post,initialized.GetBoolean()?"/admin/api/login":"/admin/api/bootstrap",
            new{username=approved.Username,password=approved.Password,email=approved.Email,provider="local"});
        if(!result.TryGetProperty("authenticated",out var authenticated)||authenticated.ValueKind!=JsonValueKind.True)
        {
            Console.Error.WriteLine(result.TryGetProperty("otpRequired",out var otp)&&otp.ValueKind==JsonValueKind.True
                ?"ADC_INITIAL_STAGE otp-required":"ADC_INITIAL_STAGE authentication-refused");
            throw new AdcInitialManagementRefusal();
        }
        session=await Call(HttpMethod.Get,"/admin/api/session");
        if(!session.TryGetProperty("authenticated",out authenticated)||authenticated.ValueKind!=JsonValueKind.True||
            session.GetProperty("username").GetString()!=approved.Username||
            session.GetProperty("role").GetString()!="Administrator"||
            session.GetProperty("privacyVersion").GetString()!=approved.PrivacyVersion)
            throw new InvalidDataException("Unexpected initial administrator session.");
        var csrf=session.GetProperty("csrf").GetString();
        if(string.IsNullOrWhiteSpace(csrf))throw new InvalidDataException("Missing initial session CSRF.");
        if(session.GetProperty("privacyAccepted").ValueKind!=JsonValueKind.True)
            _=await Call(HttpMethod.Post,"/admin/api/privacy/accept",new{version=approved.PrivacyVersion},csrf);
        session=await Call(HttpMethod.Get,"/admin/api/session");
        if(session.GetProperty("privacyAccepted").ValueKind!=JsonValueKind.True)
            throw new InvalidDataException("Privacy acknowledgement not confirmed.");
        var collection=cookies.GetCookies(target);
        var admin=collection["GatewayCoreYarpAdmin"]?.Value;
        var privacy=collection["GatewayCorePrivacy"]?.Value;
        if(string.IsNullOrWhiteSpace(admin)||string.IsNullOrWhiteSpace(privacy))
            throw new InvalidDataException("Missing authenticated management cookies.");
        // No cookies written to disk or logged. Only this local process
        // can reuse the session for its bounded readiness checks.
        cached=(admin,privacy);
        return cached.Value;
    }
}
