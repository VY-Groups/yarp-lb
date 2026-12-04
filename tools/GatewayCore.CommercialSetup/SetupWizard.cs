using System.Drawing;
using System.Windows.Forms;

// A presentation-only wrapper over the same independently verified Setup
// entry points. No passwords, private license keys or management cookies
// enter this UI. The installer and controller remain the authority; selecting
// a step or reopening this wizard cannot bypass their persisted state checks.
internal sealed class SetupWizard : Form
{
    private readonly Button commission=new(){Text="1. Install signed release",AutoSize=true};
    private readonly Button bind=new(){Text="2. Bind licensed scope",AutoSize=true};
    private readonly Button finalize=new(){Text="3. Activate and verify",AutoSize=true};
    private readonly Button close=new(){Text="Close",AutoSize=true};
    private readonly TextBox scope=new(){MaxLength=64,Width=450,CharacterCasing=CharacterCasing.Upper};
    private readonly TextBox policy=new(){Width=450,ReadOnly=true};
    private readonly TextBox pin=new(){MaxLength=64,Width=450,CharacterCasing=CharacterCasing.Upper};
    private readonly Button browse=new(){Text="Browse…",AutoSize=true};
    private readonly Label status=new(){Text="Select the appropriate stage. Existing installations will not be overwritten.",AutoSize=true,MaximumSize=new Size(620,0)};
    private readonly ProgressBar progress=new(){Style=ProgressBarStyle.Marquee,MarqueeAnimationSpeed=0,Dock=DockStyle.Fill,Height=12};
    private bool busy,failed,activated;
    internal int Result=>activated&&!failed?0:78;
    private static bool Digest(string s)=>s.Length==64&&s.All(char.IsAsciiHexDigit)&&s==s.ToUpperInvariant();
    internal SetupWizard()
    {
        Text="GatewayCore commercial installation";StartPosition=FormStartPosition.CenterScreen;
        ClientSize=new Size(690,550);MinimumSize=new Size(650,510);
        Font=new Font("Segoe UI",10);AutoScaleMode=AutoScaleMode.Dpi;
        var flow=new FlowLayoutPanel{Dock=DockStyle.Fill,FlowDirection=FlowDirection.TopDown,
            WrapContents=false,AutoScroll=true,Padding=new Padding(20)};
        Controls.Add(flow);
        void Heading(string t)=>flow.Controls.Add(new Label{Text=t,AutoSize=true,Font=new Font(Font,FontStyle.Bold),Margin=new Padding(0,12,0,3)});
        void Note(string t)=>flow.Controls.Add(new Label{Text=t,AutoSize=true,MaximumSize=new Size(620,0),Margin=new Padding(0,3,0,6)});
        Heading("GatewayCore ADC — commercial Setup");
        Note("Use only a release whose publisher and digest have been independently verified. The included engine payload is checked before installation.");
        flow.Controls.Add(commission);
        Heading("Commission the three independent identities");
        Note("After installation, import the signed controller and role licenses, protected Raft credentials, and approved bootstrap configuration using the offline commissioning procedure. Then enter the independently approved scope.");
        flow.Controls.Add(scope);flow.Controls.Add(bind);
        Heading("Finalize approved initial activation");
        Note("Select the protected activation policy and enter its independently supplied SHA-256 digest. Do not derive approval from an untrusted file.");
        var picker=new FlowLayoutPanel{AutoSize=true,WrapContents=false};picker.Controls.Add(policy);picker.Controls.Add(browse);flow.Controls.Add(picker);
        flow.Controls.Add(pin);flow.Controls.Add(finalize);
        Heading("Operation result");
        flow.Controls.Add(status);flow.Controls.Add(progress);flow.Controls.Add(close);
        commission.Click+=async (_,_)=>await Execute(["commission"],"Signed files installed. Complete offline licensing before activation.");
        bind.Click+=async (_,_)=>await Execute(["bind-scope",scope.Text],"All three license identities match the approved scope. Services remain stopped.");
        finalize.Click+=async (_,_)=>await Execute(["finalize",policy.Text,pin.Text],"Initial activation and authenticated readiness verified. Both services are configured for startup.");
        close.Click+=(_,_)=>Close();
        browse.Click+=(_,_)=>
        {
            using var dialog=new OpenFileDialog{CheckFileExists=true,CheckPathExists=true,Multiselect=false,
                Filter="Approved policy (*.json)|*.json",RestoreDirectory=true,Title="Select the protected activation policy"};
            if(dialog.ShowDialog(this)==DialogResult.OK)policy.Text=dialog.FileName;
        };
        scope.TextChanged+=(_,_)=>UpdateControls();pin.TextChanged+=(_,_)=>UpdateControls();policy.TextChanged+=(_,_)=>UpdateControls();
        FormClosing+=(_,e)=>{if(busy){e.Cancel=true;status.Text="An installer transaction is active. Closing is refused until it reaches a terminal result.";}};
        UpdateControls();
    }
    private void UpdateControls()
    {
        commission.Enabled=!busy;scope.Enabled=!busy;bind.Enabled=!busy&&Digest(scope.Text);
        policy.Enabled=!busy;pin.Enabled=!busy;browse.Enabled=!busy;finalize.Enabled=!busy&&policy.Text.Length>0&&Digest(pin.Text);
        close.Enabled=!busy;progress.MarqueeAnimationSpeed=busy?30:0;
    }
    private async Task Execute(string[] args,string success)
    {
        if(busy)return;
        if(MessageBox.Show(this,"Run this protected installer operation? Existing state and security checks remain mandatory.",
            "Confirm operation",MessageBoxButtons.OKCancel,MessageBoxIcon.Question)!=DialogResult.OK)return;
        busy=true;UpdateControls();status.Text="Executing the independently verified installer operation…";
        try
        {
            var code=await Task.Run(()=>Setup.Run(args));
            failed=code!=0;
            if(args[0]=="finalize")activated=code==0;
            else activated=false;
            status.Text=failed?"Operation refused or incomplete. Do not bypass checks; inspect the protected commissioning state and recover before retrying.":success;
        }
        catch(Exception){failed=true;activated=false;status.Text="Operation interrupted. Reviewed recovery required.";}
        finally{busy=false;UpdateControls();}
    }
}
