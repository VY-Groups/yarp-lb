using System.Drawing;
using System.Windows.Forms;

// A presentation-only wrapper over the same independently verified Setup
// entry points. No passwords, private license keys or management cookies
// enter this UI. The installer and controller remain the authority; selecting
// a step or reopening this wizard cannot bypass their persisted state checks.
internal sealed class SetupWizard : Form
{
    private readonly Button commission=new(){Text="1. Install signed release",AutoSize=true};
    private readonly Button bind=new(){Text="3. Bind licensed scope",AutoSize=true};
    private readonly ComboBox authority=new(){DropDownStyle=ComboBoxStyle.DropDownList,Width=450};
    private readonly TextBox importPin=new(){MaxLength=64,Width=450,CharacterCasing=CharacterCasing.Upper};
    // Only fixed destinations accepted by the authenticated staging worker.
    private readonly ComboBox stageItem=new(){DropDownStyle=ComboBoxStyle.DropDownList,Width=450};
    private readonly TextBox stageSource=new(){Width=450,ReadOnly=true};
    private readonly TextBox stagePin=new(){MaxLength=64,Width=450,CharacterCasing=CharacterCasing.Upper};
    private readonly Button stageBrowse=new(){Text="Browse…",AutoSize=true};
    private readonly Button stage=new(){Text="Stage protected input",AutoSize=true};
    private readonly Button perform=new(){Text="Run selected commissioning operation",AutoSize=true};
    private readonly Label instructions=new(){AutoSize=true,MaximumSize=new Size(620,0)};
    private readonly Button finalize=new(){Text="4. Activate and verify",AutoSize=true};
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
        Note("Generate requests under the permanent identities, obtain independently signed allocations, and use the protected staging operation below for returned licenses and approved inputs. Select each commissioning operation as needed.");
        authority.Items.AddRange(["Controller: prepare staging","Controller: initialize identity","Controller: generate request","Controller: import license","Gateway: initialize identity","Gateway: generate request","Gateway: import license","Gateway: verify license","L4: initialize identity","L4: generate request","L4: import license","L4: verify license","Controller: import quorum","Controller: verify quorum","Import approved bootstrap"]);
        authority.SelectedIndex=0;
        flow.Controls.Add(authority);flow.Controls.Add(instructions);
        Note("Independent import digest (when required):");flow.Controls.Add(importPin);
        Note("Independently approved allocation scope (when required):");flow.Controls.Add(scope);
        flow.Controls.Add(perform);
        Heading("Stage externally approved credentials and configuration");
        Note("Choose the fixed destination and a private local input file. Enter its independently approved SHA-256 digest. The installer verifies the input and publishes it without overwriting existing files; it never displays credential contents.");
        stageItem.Items.AddRange(["controller.lic","gateway.lic","l4.lic","quorum-import.json","quorum.json","ca.pem","client.pem","client.key","import.json","manifest.json","appsettings.json","listeners.json","l4.json","traffic.pfx","traffic.password","management.pfx","management.password","ca.crt"]);
        flow.Controls.Add(stageItem);
        var stagePicker=new FlowLayoutPanel{AutoSize=true,WrapContents=false};
        stagePicker.Controls.Add(stageSource);stagePicker.Controls.Add(stageBrowse);flow.Controls.Add(stagePicker);
        Note("Independent SHA-256 digest for this staging input:");flow.Controls.Add(stagePin);
        flow.Controls.Add(stage);
        flow.Controls.Add(bind);
        Heading("Finalize approved initial activation");
        Note("Select the protected activation policy and enter its independently supplied SHA-256 digest. Do not derive approval from an untrusted file.");
        var picker=new FlowLayoutPanel{AutoSize=true,WrapContents=false};picker.Controls.Add(policy);picker.Controls.Add(browse);flow.Controls.Add(picker);
        flow.Controls.Add(pin);flow.Controls.Add(finalize);
        Heading("Operation result");
        flow.Controls.Add(status);flow.Controls.Add(progress);flow.Controls.Add(close);
        commission.Click+=async (_,_)=>await Execute(["commission"],"Signed files installed. Complete offline licensing before activation.");
        perform.Click+=async (_,_)=>await Execute(AuthorityArgs(),"Commissioning operation verified. Services remain disabled and stopped.");
        authority.SelectedIndexChanged+=(_,_)=>UpdateControls();importPin.TextChanged+=(_,_)=>UpdateControls();
        stageItem.SelectedIndexChanged+=(_,_)=>{stageSource.Clear();stagePin.Clear();UpdateControls();};
        stageSource.TextChanged+=(_,_)=>UpdateControls();stagePin.TextChanged+=(_,_)=>UpdateControls();
        stageBrowse.Click+=(_,_)=>
        {
            using var dialog=new OpenFileDialog{CheckFileExists=true,CheckPathExists=true,Multiselect=false,
                Filter="Approved input files (*.*)|*.*",RestoreDirectory=true,Title="Select a protected local commissioning input"};
            if(dialog.ShowDialog(this)==DialogResult.OK){stagePin.Clear();stageSource.Text=dialog.FileName;}
        };
        stage.Click+=async (_,_) =>
        {
            if(stageItem.SelectedItem is string item)
                await Execute(["stage",item,stageSource.Text,stagePin.Text],"Protected input staged and digest verified. Run its corresponding import operation separately.");
        };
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
    private string[] AuthorityArgs()=>authority.SelectedIndex switch
    {
        0=>["authority","prepare"],1=>["authority","license-init"],2=>["authority","license-request"],
        3=>["authority","license-import",importPin.Text],
        4=>["role","gateway","init"],5=>["role","gateway","request"],
        6=>["role","gateway","import",importPin.Text,scope.Text],7=>["role","gateway","verify",scope.Text],
        8=>["role","l4","init"],9=>["role","l4","request"],
        10=>["role","l4","import",importPin.Text,scope.Text],11=>["role","l4","verify",scope.Text],
        12=>["authority","quorum-import",importPin.Text],13=>["authority","verify"],
        14=>["authority","bootstrap-import",importPin.Text],
        _=>throw new InvalidOperationException("Select commissioning operation.")
    };
    private void UpdateControls()
    {
        commission.Enabled=!busy;scope.Enabled=!busy;bind.Enabled=!busy&&Digest(scope.Text);
        var selected=authority.SelectedIndex;
        bool needsPin=selected is 3 or 6 or 10 or 12 or 14, needsScope=selected is 6 or 7 or 10 or 11;
        authority.Enabled=!busy;importPin.Enabled=!busy&&needsPin;
        perform.Enabled=!busy&&selected>=0&&(!needsPin||Digest(importPin.Text))&&(!needsScope||Digest(scope.Text));
        instructions.Text=selected switch
        {
            2 or 3=>@"Controller exchange: %ProgramData%\GatewayCoreADC\controller\authority-import (controller.gcr / controller.lic).",
            5 or 6=>@"Gateway exchange: %ProgramData%\GatewayCoreADC\gateway\state\ControlPlane\license-exchange (activation.gcr / activation.lic).",
            9 or 10=>@"L4 exchange: %ProgramData%\GatewayCoreADC\l4\state\license-exchange (activation.gcr / activation.lic).",
            12=>@"Use protected staging for quorum-import.json, quorum.json, ca.pem, client.pem and client.key before importing the approved quorum.",
            14=>@"Use protected staging for import.json and the exact approved configuration and certificate inventory before importing the bootstrap.",
            _=>"Run only after completing the required preceding operations. Existing identity state will not be replaced."
        };
        stageItem.Enabled=!busy;stageBrowse.Enabled=!busy&&stageItem.SelectedIndex>=0;
        stagePin.Enabled=!busy&&stageItem.SelectedIndex>=0;
        stage.Enabled=!busy&&stageItem.SelectedIndex>=0&&stageSource.Text.Length>0&&Digest(stagePin.Text);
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
            if(!failed&&args[0]=="stage"){stageSource.Clear();stagePin.Clear();}
            if(args[0]=="finalize")activated=code==0;
            else activated=false;
            status.Text=failed?"Operation refused or incomplete. Do not bypass checks; inspect the protected commissioning state and recover before retrying.":success;
        }
        catch(Exception){failed=true;activated=false;status.Text="Operation interrupted. Reviewed recovery required.";}
        finally{busy=false;UpdateControls();}
    }
}
