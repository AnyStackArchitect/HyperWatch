// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using HyperWatch.Processes;

[assembly: AssemblyTitle("HyperWatch Setup")]
[assembly: AssemblyProduct("HyperWatch")]
[assembly: AssemblyCompany("HyperWatch")]
[assembly: AssemblyVersion("1.3.9.0")]
[assembly: AssemblyFileVersion("1.3.9.0")]

namespace HyperWatch.Setup
{
    internal sealed class CertificateItem
    {
        public string Thumbprint { get; private set; }
        public string Subject { get; private set; }
        public string Issuer { get; private set; }
        public DateTime NotBefore { get; private set; }
        public DateTime NotAfter { get; private set; }

        public CertificateItem(X509Certificate2 cert)
        {
            Thumbprint = (cert.Thumbprint ?? string.Empty).Replace(" ", string.Empty);
            string simple = cert.GetNameInfo(X509NameType.SimpleName, false);
            Subject = string.IsNullOrWhiteSpace(simple) ? cert.Subject : simple;
            Issuer = cert.Issuer ?? string.Empty;
            NotBefore = cert.NotBefore;
            NotAfter = cert.NotAfter;
        }

#if HYPERWATCH_VISUAL_TEST
        internal CertificateItem(string subject, string thumbprint, DateTime notBefore, DateTime notAfter)
        {
            Subject = subject ?? string.Empty;
            Thumbprint = thumbprint ?? string.Empty;
            Issuer = "CN=HyperWatch Test CA";
            NotBefore = notBefore;
            NotAfter = notAfter;
        }
#endif

        public override string ToString()
        {
            DateTime now = DateTime.Now;
            string validity = now < NotBefore ? "Not yet valid" : now > NotAfter ? "Expired" : "Valid";
            return Subject + "   " + validity + " · Expires " + NotAfter.ToString("yyyy-MM-dd") + "   " + Thumbprint;
        }
    }

    internal sealed class BrandMark : Control
    {
        public BrandMark()
        {
            Size = new Size(38, 38);
            MinimumSize = Size;
            MaximumSize = Size;
            TabStop = false;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using (var brush = new SolidBrush(Color.FromArgb(33, 104, 219)))
                e.Graphics.FillEllipse(brush, 1, 1, 35, 35);
            using (var pen = new Pen(Color.White, 3.2f))
            {
                e.Graphics.DrawLine(pen, 10, 11, 10, 27);
                e.Graphics.DrawLine(pen, 27, 11, 27, 27);
                e.Graphics.DrawLine(pen, 10, 19, 27, 19);
            }
        }
    }

    internal sealed class SetupForm : Form
    {
        private const string PackageTrustSha256 = "__PACKAGE_TRUST_SHA256__";
        private const string PackageSigningMode = "__PACKAGE_SIGNING_MODE__";
        private const string PackageGatewayBundleSha256 = "__PACKAGE_GATEWAY_BUNDLE_SHA256__";
        private const string PackageFileInventoryBase64 = "__PACKAGE_FILE_INVENTORY_BASE64__";
        private const string ProductVersion = "1.3.9";
        private const int PackageMaximumFiles = 65536;
        private const long PackageMaximumFileBytes = 8589934592L;
        private const long PackageMaximumStagingBytes = 34359738368L;
        private const long PackageManifestMaximumBytes = 1048576L;
        private const long PackageSetupMaximumBytes = 33554432L;
        private const long PackageStagingReserveBytes = 536870912L;

        private readonly Color Accent = Color.FromArgb(33, 104, 219);
        private readonly Color TextPrimary = Color.FromArgb(31, 41, 55);
        private readonly Color TextMuted = Color.FromArgb(91, 101, 117);
        private readonly Color SurfaceMuted = Color.FromArgb(246, 248, 251);
        private readonly Color Border = Color.FromArgb(218, 224, 232);

        private readonly Panel header = new Panel();
        private readonly Panel sidebar = new Panel();
        private readonly Panel contentHost = new Panel();
        private readonly Panel footer = new Panel();
        private readonly Label pageTitle = new Label();
        private readonly Label pageSubtitle = new Label();
        private readonly Label stateBanner = new Label();
        private readonly Button backButton = new Button();
        private readonly Button nextButton = new Button();
        private readonly Button cancelButton = new Button();

        private readonly ComboBox action = Combo();
        private readonly ComboBox profile = Combo();
        private readonly ComboBox gatewayMode = Combo();
        private readonly TextBox externalGatewayUrl = Box(string.Empty);
        private readonly TextBox installPath = Box(@"C:\Program Files\HyperWatch");
        private readonly TextBox dataPath = Box(@"C:\ProgramData\HyperWatch");
        private readonly TextBox siteName = Box("HyperWatch");
        private readonly TextBox hostName = Box(Environment.MachineName);
        private readonly ComboBox certificate = Combo();
        private readonly Button createLocalCertificate = SecondaryButton("Create new local cert");
        private readonly Label certificateProgress = new Label { AutoSize = false, Visible = false };
        private readonly Button restartNowButton = SecondaryButton("Restart now");
        private readonly CheckBox allowUntrustedSelfSigned = new CheckBox {
            Text = "Use this self-signed HTTPS certificate (other computers must trust it manually)",
            AutoSize = false, Width = 670, Height = 44
        };
        private readonly TextBox appPoolName = Box("HyperWatch");
        private readonly TextBox sitePath = Box(@"C:\ProgramData\HyperWatch-Web");
        private readonly TextBox bootstrapAdmin = Box(string.Empty);
        private readonly CheckBox removeData = new CheckBox { Text = "Delete HyperWatch application data and Setup-owned backups", AutoSize = true };
        private readonly CheckBox removePrereqs = new CheckBox { Text = "Remove prerequisites installed by HyperWatch Setup", AutoSize = true };

        private readonly FlowLayoutPanel systemChecks = new FlowLayoutPanel();
        private readonly Button recheckButton = SecondaryButton("Recheck");
        private readonly RichTextBox reviewBox = ReadOnlyText();
        private readonly ProgressBar progress = new ProgressBar();
        private readonly Label progressStage = new Label();
        private readonly Label downloadLabel = new Label();
        private readonly ProgressBar downloadBar = new ProgressBar();
        private readonly Button detailsButton = SecondaryButton("Show details");
        private readonly RichTextBox detailsBox = ReadOnlyText();
        private readonly Label resultTitle = new Label();
        private readonly Label resultText = new Label();
        private readonly LinkLabel logLink = new LinkLabel();
        private readonly LinkLabel openHyperWatchLink = new LinkLabel();
        private readonly CheckBox launchHyperWatch = new CheckBox {
            Text = "Launch HyperWatch when Setup closes",
            AutoSize = true,
            Visible = false,
            AccessibleName = "Launch HyperWatch in the default web browser"
        };

        private readonly List<Panel> pages = new List<Panel>();
        private readonly List<Label> stepLabels = new List<Label>();
        private List<int> activePageOrder = new List<int>();
        private int activePosition;
        private bool assessmentReady;
        private int planRevision;
        private int assessmentGeneration;
        private readonly System.Runtime.CompilerServices.ConditionalWeakTable<Dictionary<string, object>, PackageGatewayProof> gatewayAssessmentProofs =
            new System.Runtime.CompilerServices.ConditionalWeakTable<Dictionary<string, object>, PackageGatewayProof>();
        private sealed class PackageGatewayProof
        {
            internal readonly string Commit, Tree, Digest, Origin;
            internal readonly int Generation, Revision;
            internal PackageGatewayProof(string commit, string tree, string digest, string origin, int generation, int revision)
            { Commit = commit; Tree = tree; Digest = digest; Origin = origin; Generation = generation; Revision = revision; }
            internal bool Matches(Dictionary<string, object> selected)
            {
                return selected.Count == 7 && SetupForm.Text(selected, "sourceCommit") == Commit && SetupForm.Text(selected, "sourceTree") == Tree &&
                    SetupForm.Text(selected, "bundleManifestSha256") == Digest && SetupForm.Text(selected, "publicOrigin") == Origin && SetupForm.Text(selected, "mode") == "LocalManagedWsl" &&
                    selected.ContainsKey("nativeQualified") && selected["nativeQualified"] is bool && !SetupForm.Bool(selected, "nativeQualified") &&
                    selected.ContainsKey("installed") && selected["installed"] is bool && !SetupForm.Bool(selected, "installed");
            }
        }
        private bool busy;
        private bool discoveryComplete;
        private const string FailedInstallCleanupLabel = "Clean up failed install";
        private bool failedInstallCleanup;
        // Set when a clean Install failed and rollback was proven, so the wizard can start again with the same choices.
        private bool retryAvailable;
        private string pendingAction = string.Empty;
        private Dictionary<string, object> resumePlan;
        private string pendingGatewayMode = "Preserve";
        private string pendingCertificateThumbprint = string.Empty;
        private string pendingExternalGatewayUrl = string.Empty;
        private string assessmentJson = string.Empty;
        private string[] microsoftPrerequisites = new string[0];
        private string lastLogPath = string.Empty;
        private string trustedSourcePath;
        private string recordedCertificateThumbprint = string.Empty;
        private string recordedLocalSelfSignedThumbprint = string.Empty;

        private enum PageKind
        {
            Welcome = 0,
            Monitoring = 1,
            Installation = 2,
            Web = 3,
            Administrator = 4,
            SystemCheck = 5,
            Review = 6,
            Progress = 7,
            Complete = 8
        }

        public SetupForm()
        {
            base.Text = "HyperWatch Setup " + ProductVersion;
            Icon = System.Drawing.Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            ShowIcon = true;
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            Width = 980;
            Height = 700;
            MinimumSize = new Size(900, 650);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.White;
            ForeColor = TextPrimary;
            Font = new Font("Segoe UI", 9F);
            KeyPreview = true;

            BuildChrome();
            BuildPages();
            LoadCertificates();
            HookPlanInvalidation();
            bootstrapAdmin.Text = CurrentWindowsPrincipal();
#if HYPERWATCH_VISUAL_TEST
            if (!string.Equals(Environment.GetEnvironmentVariable("HYPERWATCH_VISUAL_PROOF"), "true", StringComparison.OrdinalIgnoreCase))
#endif
            {
                Shown += async delegate { await DiscoverActionsAsync(); };
            }
            Shown += delegate { ConstrainToWorkingArea(); };
            FormClosing += SetupForm_FormClosing;
        }

        private void ConstrainToWorkingArea()
        {
            // Initial DPI scaling may exceed the desktop's usable height.
            // Preserve the wizard footer and rely on page-body vertical
            // scrolling rather than allowing Windows to clip its controls.
            Rectangle working = Screen.FromControl(this).WorkingArea;
            int maxWidth = Math.Max(900, Math.Min(1366, working.Width - 16));
            int maxHeight = Math.Max(650, Math.Min(768, working.Height - 16));
            MinimumSize = new Size(Math.Min(900, maxWidth), Math.Min(650, maxHeight));
            if (Width > maxWidth || Height > maxHeight)
                Size = new Size(Math.Min(Width, maxWidth), Math.Min(Height, maxHeight));
        }

        private void BuildChrome()
        {
            header.Dock = DockStyle.Top;
            header.Height = 72;
            header.BackColor = Color.White;
            header.Padding = new Padding(24, 16, 20, 12);
            header.Paint += delegate(object sender, PaintEventArgs e)
            {
                using (var pen = new Pen(Border))
                    e.Graphics.DrawLine(pen, 0, header.Height - 1, header.Width, header.Height - 1);
            };

            var brand = new BrandMark { Location = new Point(24, 17) };
            var product = new Label {
                Text = "HyperWatch",
                Font = new Font("Segoe UI Semibold", 15F),
                ForeColor = TextPrimary,
                AutoSize = true,
                Location = new Point(72, 16)
            };
            var version = new Label {
                Text = "Setup " + ProductVersion,
                Font = new Font("Segoe UI", 9F),
                ForeColor = TextMuted,
                AutoSize = true,
                Location = new Point(74, 43)
            };
            header.Controls.Add(brand);
            header.Controls.Add(product);
            header.Controls.Add(version);
            header.Layout += delegate {
                version.Top = product.Bottom + 2;
                header.Height = Math.Max(header.Height, version.Bottom + 12);
            };

            sidebar.Dock = DockStyle.Left;
            sidebar.Width = 205;
            sidebar.BackColor = SurfaceMuted;
            sidebar.Padding = new Padding(18, 22, 14, 12);
            sidebar.Layout += delegate {
                if(stepLabels.Count == 0)return;
                int row = Math.Min(54, Math.Max(1,(sidebar.ClientSize.Height - 12) / stepLabels.Count));
                for(int i=0;i<stepLabels.Count;i++)
                    stepLabels[i].SetBounds(4,6+i*row,Math.Max(1,sidebar.ClientSize.Width-12),Math.Max(1,row-4));
            };

            contentHost.Dock = DockStyle.Fill;
            contentHost.BackColor = Color.White;
            contentHost.Padding = new Padding(34, 24, 34, 20);

            footer.Dock = DockStyle.Bottom;
            footer.Height = 68;
            footer.BackColor = Color.White;
            footer.Padding = new Padding(18, 14, 18, 14);
            footer.Paint += delegate(object sender, PaintEventArgs e)
            {
                using (var pen = new Pen(Border))
                    e.Graphics.DrawLine(pen, 0, 0, footer.Width, 0);
            };

            backButton.Text = "Back";
            backButton.Width = 90;
            backButton.Height = 32;
            StyleSecondary(backButton);
            backButton.Click += async delegate {
                if (CurrentPageKind() == PageKind.Complete && retryAvailable) await RetryAfterProvenRollbackAsync();
                else Navigate(-1);
            };

            nextButton.Text = "Next";
            nextButton.Width = 98;
            nextButton.Height = 32;
            StylePrimary(nextButton);
            nextButton.Click += async delegate { await NextAsync(); };

            cancelButton.Text = "Cancel";
            cancelButton.Width = 90;
            cancelButton.Height = 32;
            StyleSecondary(cancelButton);
            cancelButton.Click += delegate
            {
                if (busy)
                {
                    MessageBox.Show(this,
                        "Setup is busy. Wait for the current check or setup operation to finish before closing.",
                        "HyperWatch Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                Close();
            };

            var buttons = new FlowLayoutPanel {
                Dock = DockStyle.Right,
                Width = 310,
                FlowDirection = FlowDirection.RightToLeft,
                WrapContents = false,
                Padding = new Padding(0),
                Margin = new Padding(0)
            };
            buttons.Controls.Add(nextButton);
            buttons.Controls.Add(backButton);
            buttons.Controls.Add(cancelButton);
            footer.Controls.Add(buttons);

            Controls.Add(contentHost);
            Controls.Add(sidebar);
            Controls.Add(footer);
            Controls.Add(header);
        }

        private void BuildPages()
        {
            pages.Add(BuildWelcomePage());
            pages.Add(BuildMonitoringPage());
            pages.Add(BuildInstallationPage());
            pages.Add(BuildWebPage());
            pages.Add(BuildAdministratorPage());
            pages.Add(BuildSystemCheckPage());
            pages.Add(BuildReviewPage());
            pages.Add(BuildProgressPage());
            pages.Add(BuildCompletePage());

            foreach (Panel page in pages)
            {
                page.Dock = DockStyle.Fill;
                page.Visible = false;
                contentHost.Controls.Add(page);
            }

            activePageOrder = InstallOrder();
            RebuildSidebar();
            ShowPage(0);
        }

        private Panel Page(string title, string subtitle, Control body)
        {
            // Dock the scrollable body within a reserved title/header region.
            // Anchoring a child to the default 200x100 Panel introduced negative
            // margins and oversized children after DPI/layout recalculation.
            var panel = new Panel {
                BackColor = Color.White,
                Size = new Size(690, 522),
                Padding = new Padding(0, 92, 0, 0)
            };
            var titleLabel = new Label {
                Text = title,
                Font = new Font("Segoe UI Semibold", 18F),
                ForeColor = TextPrimary,
                AutoSize = true,
                Location = new Point(0, 0)
            };
            var subtitleLabel = new Label {
                Text = subtitle,
                Name = "PageSubtitle",
                Font = new Font("Segoe UI", 9.5F),
                ForeColor = TextMuted,
                AutoSize = false,
                Width = 680,
                Height = 42,
                Location = new Point(2, 38),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            body.Size = new Size(690, 430);
            body.Dock = DockStyle.Fill;
            var scrollBody = body as ScrollableControl;
            if (scrollBody != null) scrollBody.AutoScroll = true;
            var designWidths = new Dictionary<Control, int>();
            foreach (Control child in body.Controls)
            {
                // Only content-width controls need fitting; compact action
                // buttons, intrinsic labels, and controls remain natural size.
                // Native TextBox.AutoSize controls its height, not its width.
                // Wide text fields still need fitting when a scrollbar appears.
                if ((!child.AutoSize || child is TextBoxBase) && child.Width >= 280)
                {
                    designWidths.Add(child, child.Width);
                    child.Anchor = AnchorStyles.Top | AnchorStyles.Left;
                }
            }

            bool fitting = false;
            EventHandler fitWidth = delegate
            {
                if (fitting || body.IsDisposed) return;
                fitting = true;
                try
                {
                    // Reserve a vertical scrollbar even if the content only
                    // overflows after 150% DPI scaling. Never enable a
                    // horizontal scroll path for the Setup wizard.
                    int available = Math.Max(1, body.ClientSize.Width -
                        SystemInformation.VerticalScrollBarWidth - 18);
                    foreach (var pair in designWidths)
                    {
                        int desired = Math.Min(pair.Value, available);
                        if (pair.Key.Width != desired) pair.Key.Width = desired;
                        var note = pair.Key as Label;
                        if (note != null && note.Name == "PageNote")
                            note.Height = note.GetPreferredSize(new Size(desired, 0)).Height;
                    }
                }
                finally { fitting = false; }
            };
            body.SizeChanged += fitWidth;
            body.Layout += delegate { fitWidth(body, EventArgs.Empty); };

            panel.Controls.Add(body);
            panel.Controls.Add(subtitleLabel);
            panel.Controls.Add(titleLabel);
            bool fittingHeading = false;
            panel.Layout += delegate {
                if(fittingHeading)return;
                fittingHeading=true;
                try {
                    // Keep the fixed page heading at the origin after DPI
                    // and dock-padding adjustments move child coordinates.
                    titleLabel.Location = Point.Empty;
                    subtitleLabel.Top = titleLabel.Bottom + 4;
                    subtitleLabel.Width = Math.Max(1,panel.ClientSize.Width-subtitleLabel.Left);
                    // Use Label's native text flags and padding so measurement
                    // and painting agree at the actual Windows display DPI.
                    subtitleLabel.Height = subtitleLabel.GetPreferredSize(
                        new Size(subtitleLabel.Width, 0)).Height;
                    panel.Padding = new Padding(0,subtitleLabel.Bottom + 12,0,0);
                } finally { fittingHeading=false; }
            };
            return panel;
        }

        private Panel BuildWelcomePage()
        {
            var body = new Panel();
            var intro = new Label {
                Text = "Choose an action for this management server.",
                ForeColor = TextPrimary,
                AutoSize = false,
                Width = 650,
                Height = 42,
                Location = new Point(0, 0)
            };
            var actionLabel = FieldLabel("Action");
            actionLabel.Location = new Point(0, 48);
            action.Location = new Point(0, 72);
            action.Width = 350;
            action.AccessibleName = "Setup action";

            stateBanner.AutoSize = false;
            stateBanner.Width = 650;
            stateBanner.Height = 82;
            // Lifecycle messages can need three or more lines at high DPI. The
            // page fits a PageNote to its text; keep the usual size as a minimum.
            stateBanner.Name = "PageNote";
            stateBanner.MinimumSize = new Size(0, 82);
            stateBanner.TextChanged += delegate { body.PerformLayout(); };
            stateBanner.Location = new Point(0, 126);
            stateBanner.Padding = new Padding(12);
            stateBanner.BackColor = SurfaceMuted;
            stateBanner.ForeColor = TextMuted;
            stateBanner.Text = "Checking this server for an existing HyperWatch installation...";

            body.Controls.Add(intro);
            body.Controls.Add(actionLabel);
            body.Controls.Add(action);
            body.Controls.Add(stateBanner);
            return Page("Welcome", "Setup detects the current HyperWatch lifecycle state before offering an action.", body);
        }

        private Panel BuildMonitoringPage()
        {
            var body = new Panel();
            var label = FieldLabel("Monitoring");
            label.Location = new Point(0, 0);
            profile.Location = new Point(0, 26);
            profile.Width = 420;
            profile.AccessibleName = "Monitoring profile";
            profile.Items.AddRange(new object[] { "Cluster", "Standalone", "Both" });
            profile.SelectedIndex = 0;

            var note = Note("Cluster monitors Failover Cluster and clustered Hyper-V. Standalone monitors individual Hyper-V hosts without installing local Hyper-V management tooling. Both enables both collection paths.");
            note.Location = new Point(0, 78);
            body.Controls.Add(label);
            body.Controls.Add(profile);
            body.Controls.Add(note);
            AddLabeled(body, "Optional browser RDP gateway", gatewayMode, 190);
            gatewayMode.AccessibleName = "Optional browser RDP gateway mode";
            gatewayMode.Items.AddRange(new object[] {
                "Keep current browser RDP settings", "Core only (no gateway changes)",
                "Existing external Guacamole gateway (unqualified)", "Local managed WSL gateway"
            });
            gatewayMode.SelectedIndex = 1;
            AddLabeled(body, "External gateway HTTPS endpoint", externalGatewayUrl, 276);
            externalGatewayUrl.AccessibleName = "External Guacamole HTTPS endpoint without credentials";
            externalGatewayUrl.Enabled = false;
            var gatewayNote = Note("Core only installs monitoring independently of WSL. Local managed setup requires a verified gateway bundle matching this package and an HTTPS publication name. Setup provisions its restricted account and native runtime; guest acceptance remains separate. External selection records an existing HTTPS endpoint. After installation an Admin reviews it, pairs its protected key, checks the saved gateway and explicitly enables browser RDP; Setup does not provision the external host.");
            gatewayNote.Location = new Point(0, 365);
            body.Controls.Add(gatewayNote);
            return Page("Monitoring", "Select the Hyper-V environment types this HyperWatch installation will monitor.", body);
        }

        private Panel BuildInstallationPage()
        {
            var body = new Panel();
            AddLabeled(body, "Application path", installPath, 0);
            AddLabeled(body, "Data path", dataPath, 86);
            var note = Note("Application, data, IIS content, and Setup state remain isolated so repair, backup, and uninstall ownership stay deterministic.");
            note.Location = new Point(0, 180);
            body.Controls.Add(note);
            return Page("Installation", "Choose dedicated local paths for HyperWatch application and data state.", body);
        }

        private Panel BuildWebPage()
        {
            var body = new Panel();
            AddLabeled(body, "HTTPS host name", hostName, 0);
            AddLabeled(body, "HTTPS certificate", certificate, 78);
            certificate.DropDownWidth = 720;
            createLocalCertificate.Location = new Point(0, 150);
            createLocalCertificate.Width = 238;
            createLocalCertificate.AccessibleName = "Create new local HTTPS certificate";
            createLocalCertificate.Click += async delegate { await CreateLocalCertificateAsync(); };
            certificateProgress.Location = new Point(250, 157);
            certificateProgress.Size = new Size(420, 24);
            certificateProgress.ForeColor = TextMuted;
            certificateProgress.AccessibleName = "Certificate creation progress";
            body.Controls.Add(certificateProgress);
            allowUntrustedSelfSigned.Location = new Point(0, 193);
            allowUntrustedSelfSigned.AccessibleName = "Acknowledge local self-signed certificate trust limitations";
            var certificateNote = Note("A new local certificate lasts one year and is not automatically trusted by other computers. Use organization-trusted TLS for production.");
            certificateNote.Location = new Point(0, 244);
            body.Controls.Add(createLocalCertificate);
            body.Controls.Add(allowUntrustedSelfSigned);
            body.Controls.Add(certificateNote);
            AddLabeled(body, "IIS site name", siteName, 327);
            AddLabeled(body, "IIS application pool", appPoolName, 403);
            AddLabeled(body, "IIS site path", sitePath, 479);
            return Page("Web Access", "Publish HyperWatch through the dedicated IIS HTTPS and Windows Authentication boundary.", body);
        }

        private Panel BuildAdministratorPage()
        {
            var body = new Panel();
            var who = FieldLabel("Initial administrator");
            who.Location = new Point(0, 0);
            bootstrapAdmin.Location = new Point(0, 26);
            bootstrapAdmin.Width = 480;
            bootstrapAdmin.ReadOnly = true;
            bootstrapAdmin.TabStop = false;
            var note = Note("Setup creates the fixed local HyperWatch role groups and adds this Windows principal to HyperWatch Administrators. Additional users and groups are managed in HyperWatch after installation.");
            note.Location = new Point(0, 82);
            body.Controls.Add(who);
            body.Controls.Add(bootstrapAdmin);
            body.Controls.Add(note);
            return Page("Initial Administrator", "Confirm the Windows principal that will receive the first HyperWatch Admin role.", body);
        }

        private Panel BuildSystemCheckPage()
        {
            var body = new Panel();
            recheckButton.Location = new Point(0, 0);
            recheckButton.Click += async delegate { await RunSystemCheckAsync(); };
            systemChecks.Location = new Point(0, 50);
            systemChecks.Width = 690;
            systemChecks.Height = 365;
            // The page provides vertical scrolling for the whole
            // prerequisite inventory. A nested scrollable FlowLayoutPanel
            // was independently producing a horizontal scrollbar.
            systemChecks.AutoScroll = false;
            systemChecks.FlowDirection = FlowDirection.TopDown;
            systemChecks.WrapContents = false;
            systemChecks.Padding = new Padding(0, 0, 8, 0);
            systemChecks.SizeChanged += delegate { FitSystemCheckRows(); };
            systemChecks.ControlAdded += delegate { FitSystemCheckRows(); };
            systemChecks.Layout += delegate { FitSystemCheckRows(); };
            body.Controls.Add(recheckButton);
            body.Controls.Add(systemChecks);
            return Page("System Check", "HyperWatch verifies the selected plan before Windows, IIS, or application state is changed.", body);
        }

        private Panel BuildReviewPage()
        {
            var body = new Panel();
            reviewBox.Location = new Point(0, 0);
            reviewBox.Width = 690;
            reviewBox.Height = 330;
            reviewBox.BackColor = SurfaceMuted;
            reviewBox.BorderStyle = BorderStyle.FixedSingle;

            removeData.Location = new Point(0, 350);
            removePrereqs.Location = new Point(0, 380);
            removeData.AutoSize = false;
            removeData.Width = 650;
            removeData.Height = 30;
            removePrereqs.AutoSize = false;
            removePrereqs.Width = 650;
            removePrereqs.Height = 30;
            removeData.Visible = false;
            removePrereqs.Visible = false;

            body.Controls.Add(reviewBox);
            body.Controls.Add(removeData);
            body.Controls.Add(removePrereqs);
            return Page("Review", "Review exactly what Setup will change before continuing.", body);
        }

        private Panel BuildProgressPage()
        {
            var body = new Panel();
            progressStage.Text = "Preparing HyperWatch Setup...";
            progressStage.Font = new Font("Segoe UI Semibold", 10F);
            progressStage.ForeColor = TextPrimary;
            progressStage.AutoSize = false;
            progressStage.Width = 650;
            progressStage.Height = 32;
            progressStage.Location = new Point(0, 8);

            progress.Location = new Point(0, 42);
            progress.Width = 650;
            progress.Height = 20;
            progress.Style = ProgressBarStyle.Marquee;
            progress.MarqueeAnimationSpeed = 22;

            // Shown only while Setup downloads a Microsoft prerequisite.
            downloadLabel.Font = new Font("Segoe UI", 9F);
            downloadLabel.ForeColor = TextPrimary;
            downloadLabel.AutoSize = false;
            downloadLabel.Width = 600;
            downloadLabel.Height = 56;
            downloadLabel.Location = new Point(0, 68);
            downloadLabel.Visible = false;
            downloadBar.Location = new Point(0, 126);
            downloadBar.Width = 600;
            downloadBar.Height = 12;
            downloadBar.Style = ProgressBarStyle.Continuous;
            downloadBar.Minimum = 0;
            downloadBar.Maximum = 1000;
            downloadBar.Visible = false;

            detailsButton.Location = new Point(0, 150);
            detailsButton.AutoSize = true;
            detailsButton.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            detailsButton.MinimumSize = new Size(120, 32);
            detailsButton.Click += delegate
            {
                detailsBox.Visible = !detailsBox.Visible;
                detailsButton.Text = detailsBox.Visible ? "Hide details" : "Show details";
            };
            detailsBox.Location = new Point(0, 194);
            detailsBox.Width = 690;
            detailsBox.Height = 196;
            detailsBox.Visible = false;
            detailsBox.BackColor = SurfaceMuted;

            body.Controls.Add(progressStage);
            body.Controls.Add(progress);
            body.Controls.Add(downloadLabel);
            body.Controls.Add(downloadBar);
            body.Controls.Add(detailsButton);
            body.Controls.Add(detailsBox);
            return Page("Progress", "Setup is applying the reviewed HyperWatch lifecycle transaction.", body);
        }

        private Panel BuildCompletePage()
        {
            var body = new Panel();
            resultTitle.Font = new Font("Segoe UI Semibold", 16F);
            resultTitle.ForeColor = TextPrimary;
            resultTitle.AutoSize = true;
            resultTitle.Location = new Point(0, 4);

            resultText.ForeColor = TextMuted;
            resultText.AutoSize = false;
            resultText.Width = 660;
            resultText.Height = 100;
            resultText.Location = new Point(0, 48);

            logLink.Text = "Open setup log";
            logLink.AutoSize = true;
            logLink.Location = new Point(0, 166);
            logLink.LinkClicked += delegate { OpenLog(); };

            openHyperWatchLink.Text = "Open HyperWatch";
            openHyperWatchLink.AutoSize = true;
            openHyperWatchLink.Location = new Point(0, 196);
            openHyperWatchLink.LinkClicked += delegate { OpenHyperWatch(); };

            body.Controls.Add(resultTitle);
            body.Controls.Add(resultText);
            body.Controls.Add(logLink);
            body.Controls.Add(openHyperWatchLink);
            body.Controls.Add(launchHyperWatch);
            restartNowButton.Width = 160;
            restartNowButton.Visible = false;
            restartNowButton.AccessibleName = "Restart this server now";
            restartNowButton.Click += delegate { RestartNow(); };
            body.Controls.Add(restartNowButton);
            bool fittingResult=false;
            body.Layout += delegate {
                if(fittingResult)return;
                fittingResult=true;
                try {
                    resultTitle.Top=4+body.AutoScrollPosition.Y;
                    resultText.Top=resultTitle.Bottom+8;
                    resultText.Height=TextRenderer.MeasureText(resultText.Text,resultText.Font,
                        new Size(Math.Max(1,resultText.Width),int.MaxValue),TextFormatFlags.WordBreak).Height+4;
                    logLink.Top=resultText.Bottom+16;
                    openHyperWatchLink.Top=logLink.Bottom+12;
                    launchHyperWatch.Top=openHyperWatchLink.Bottom+18;
                    launchHyperWatch.Left=0;
                    restartNowButton.Top=logLink.Visible ? logLink.Bottom+16 : resultText.Bottom+16;
                    restartNowButton.Left=0;
                }finally{fittingResult=false;}
            };
            resultText.TextChanged += delegate {body.PerformLayout();};
            return Page("Result", "Review the outcome of the selected Setup action.", body);
        }

        private void HookPlanInvalidation()
        {
            EventHandler invalidate = delegate
            {
                planRevision++;
                assessmentReady = false;
                assessmentJson = string.Empty;
                microsoftPrerequisites = new string[0];
                if (CurrentPageKind() == PageKind.SystemCheck)
                    RenderSystemMessage("The selected plan changed. Run System Check again.", "warning");
                UpdateNavigation();
            };
            profile.SelectedIndexChanged += invalidate;
            gatewayMode.SelectedIndexChanged += delegate {
                externalGatewayUrl.Enabled = GatewayModeForCurrentPlan() == "External";
                if (!externalGatewayUrl.Enabled) externalGatewayUrl.Text = string.Empty;
                invalidate(null, EventArgs.Empty);
            };
            externalGatewayUrl.TextChanged += invalidate;
            installPath.TextChanged += invalidate;
            dataPath.TextChanged += invalidate;
            siteName.TextChanged += invalidate;
            hostName.TextChanged += invalidate;
            certificate.SelectedIndexChanged += delegate {
                UpdateCertificateAcknowledgement();
                invalidate(null, EventArgs.Empty);
            };
            allowUntrustedSelfSigned.CheckedChanged += invalidate;
            appPoolName.TextChanged += invalidate;
            sitePath.TextChanged += invalidate;
            action.SelectedIndexChanged += delegate
            {
                if (!discoveryComplete) return;
                LoadInstalledStateForLifecycleAction();
                RebuildPageOrder();
                invalidate(null, EventArgs.Empty);
            };
        }

        private async Task DiscoverActionsAsync()
        {
            busy = true;
            UpdateNavigation();
            try
            {
                Dictionary<string, object> root = await RunAssessmentProcessAsync(true);
                Dictionary<string, object> state = Dict(root, "actionState");
                string lifecycle = Text(state, "state");
                failedInstallCleanup = lifecycle == "failed-install";
                object[] actions = ArrayValue(state, "validActions");
                pendingAction = Text(state, "pendingAction");
                resumePlan = Dict(state, "resumePlan");

                discoveryComplete = false;
                action.Items.Clear();
                foreach (object value in actions)
                {
                    string item = Convert.ToString(value);
                    if (!string.IsNullOrWhiteSpace(item)) action.Items.Add(failedInstallCleanup && item == "Uninstall" ? FailedInstallCleanupLabel : item);
                }
                if (action.Items.Count > 0) action.SelectedIndex = action.Items.Contains("Resume") ? action.Items.IndexOf("Resume") : 0;
                discoveryComplete = true;

                if (lifecycle == "blocked" || lifecycle == "unfinished-uninstall" || failedInstallCleanup)
                {
                    stateBanner.BackColor = Color.FromArgb(255, 244, 230);
                    stateBanner.ForeColor = Color.FromArgb(143, 79, 0);
                }
                else
                {
                    stateBanner.BackColor = SurfaceMuted;
                    stateBanner.ForeColor = TextMuted;
                }
                stateBanner.Text = Text(state, "message");
                LoadInstalledStateForLifecycleAction();
                RebuildPageOrder();
            }
            catch (Exception ex)
            {
                discoveryComplete = true;
                failedInstallCleanup = false;
                action.Items.Clear();
                stateBanner.BackColor = Color.FromArgb(255, 238, 238);
                stateBanner.ForeColor = Color.FromArgb(161, 39, 39);
                stateBanner.Text = ex is HostHelperLoadException ? ex.Message
                    : "Setup could not establish lifecycle state: " + ex.Message;
            }
            finally
            {
                busy = false;
                UpdateNavigation();
            }
        }

        private void LoadInstalledStateForLifecycleAction()
        {
            string selected = SelectedAction();
            pendingGatewayMode = "Preserve";
            pendingExternalGatewayUrl = string.Empty;
            pendingCertificateThumbprint = string.Empty;
            recordedCertificateThumbprint = string.Empty;
            recordedLocalSelfSignedThumbprint = string.Empty;
            allowUntrustedSelfSigned.Checked = false;
            bool existing = selected == "Modify" || selected == "Repair" || selected == "Uninstall" || selected == "Resume";
            if (!existing)
            {
                gatewayMode.SelectedIndex = 1;
                externalGatewayUrl.Text = string.Empty;
                SetLifecycleFieldsReadOnly(false);
                createLocalCertificate.Enabled = true;
                allowUntrustedSelfSigned.Enabled = true;
                return;
            }
            // The protected prerequisite plan supplies the intended changes on Resume.
            // The installed ledger below separately describes existing ownership.
            gatewayMode.SelectedIndex = 0;
            externalGatewayUrl.Text = string.Empty;

            string statePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HyperWatch-Setup", "setup-state.json");
            if (!File.Exists(statePath))
            {
                if (selected == "Resume") throw new InvalidOperationException("The prerequisite checkpoint is missing. Reopen Setup after restoring its ownership record.");
                SetLifecycleFieldsReadOnly(true);
                return;
            }
            try
            {
                var serializer = new JavaScriptSerializer();
                var state = serializer.DeserializeObject(File.ReadAllText(statePath)) as Dictionary<string, object>;
                if (state == null || (selected == "Resume" &&
                    (Text(state, "pendingAction") != pendingAction || !Bool(Dict(state, "prerequisites"), "rebootRequired"))))
                    throw new InvalidOperationException("The recorded prerequisite checkpoint changed. Reopen Setup to review the current action.");
                installPath.Text = Text(state, "installPath");
                dataPath.Text = Text(state, "dataPath");
                string installedProfile = Text(state, "monitoringProfile");
                ConfigureLifecycleMonitoringChoices(selected, installedProfile);

                Dictionary<string, object> iis = Dict(state, "iis");
                if (iis.Count > 0)
                {
                    string value = Text(iis, "siteName"); if (value.Length > 0) siteName.Text = value;
                    value = Text(iis, "appPoolName"); if (value.Length > 0) appPoolName.Text = value;
                    value = Text(iis, "sitePath"); if (value.Length > 0) sitePath.Text = value;
                    value = Text(iis, "hostName"); if (value.Length > 0) hostName.Text = value;
                    value = Text(iis, "certificateThumbprint");
                    recordedCertificateThumbprint = value;
                    SelectRecordedCertificate(value, iis);
                }
                if (selected == "Resume") ApplyResumePlan(resumePlan, iis);
            }
            catch
            {
                if (selected == "Resume") throw;
            }
            SetLifecycleFieldsReadOnly(true);
            profile.Enabled = selected == "Modify";
            certificate.Enabled = selected == "Modify";
            createLocalCertificate.Enabled = false;
            allowUntrustedSelfSigned.Enabled = false;
        }

        private void SelectCertificate(string thumbprint)
        {
            certificate.SelectedItem = certificate.Items.OfType<CertificateItem>().FirstOrDefault(
                item => item.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase));
        }

        private void SelectRecordedCertificate(string thumbprint, Dictionary<string, object> iis)
        {
            recordedLocalSelfSignedThumbprint = Bool(iis, "allowUntrustedSelfSignedCertificate")
                ? Text(iis, "localSelfSignedThumbprint") : string.Empty;
            SelectCertificate(thumbprint);
            UpdateCertificateAcknowledgement();
        }

        private void UpdateCertificateAcknowledgement()
        {
            // A new selection needs its own consent on Install. During maintenance,
            // only the exact thumbprint in the protected ledger carries the exception.
            allowUntrustedSelfSigned.Checked = SelectedAction() != "Install" &&
                recordedLocalSelfSignedThumbprint.Length != 0 &&
                recordedLocalSelfSignedThumbprint.Equals(CertificateThumbprintForCurrentPlan(), StringComparison.OrdinalIgnoreCase);
        }

        private void ApplyResumePlan(Dictionary<string, object> plan, Dictionary<string, object> iis)
        {
            // Discovery projects the reviewed plan from the checkpoint. Missing choices
            // cannot be recovered from form defaults or the administrator now signed in.
            string[] fields = { "gatewayMode", "monitoringProfile", "externalGatewayUrl",
                "iisSitePath", "certificateThumbprint", "bootstrapAdministrator" };
            if (plan == null || fields.Any(key => !plan.ContainsKey(key) || !(plan[key] is string)))
                throw new InvalidOperationException("The prerequisite checkpoint is missing reviewed choices. Restore the original checkpoint before resuming.");
            string mode = (string)plan["gatewayMode"];
            string monitoring = (string)plan["monitoringProfile"];
            string endpoint = (string)plan["externalGatewayUrl"];
            string thumbprint = (string)plan["certificateThumbprint"];
            string administrator = (string)plan["bootstrapAdministrator"];
            string site = (string)plan["iisSitePath"];
            string[] modes = { "Preserve", "CoreOnly", "External", "LocalManagedWsl" };
            int modeIndex = Array.IndexOf(modes, mode);
            if (!new[] { "Install", "Modify" }.Contains(pendingAction) ||
                modeIndex < 0 || !new[] { "Standalone", "Cluster", "Both" }.Contains(monitoring) ||
                (mode != "External" && endpoint.Length != 0) ||
                string.IsNullOrWhiteSpace(site) || !System.Text.RegularExpressions.Regex.IsMatch(thumbprint, @"\A[0-9a-fA-F]{40}\z") ||
                (pendingAction == "Install" ? string.IsNullOrWhiteSpace(administrator) : administrator.Length != 0))
                throw new InvalidOperationException("The recorded prerequisite plan is incomplete or invalid. Restore the original checkpoint before resuming.");

            pendingGatewayMode = mode;
            pendingExternalGatewayUrl = mode == "External" ? CanonicalExternalGatewayEndpoint(endpoint) : string.Empty;
            gatewayMode.SelectedIndex = modeIndex;
            externalGatewayUrl.Text = pendingExternalGatewayUrl;
            ConfigureLifecycleMonitoringChoices("Resume", monitoring);
            sitePath.Text = site;
            bootstrapAdmin.Text = administrator;
            pendingCertificateThumbprint = thumbprint;
            SelectRecordedCertificate(thumbprint, iis);
        }

        private void ConfigureLifecycleMonitoringChoices(string selectedAction, string installedProfile)
        {
            if (string.IsNullOrWhiteSpace(installedProfile)) return;

            profile.BeginUpdate();
            try
            {
                profile.Items.Clear();
                if (selectedAction == "Modify")
                {
                    // Modify is additive-only. Do not offer capability-removal choices the
                    // backend will correctly refuse later in the transaction.
                    if (installedProfile == "Cluster")
                        profile.Items.AddRange(new object[] { "Cluster", "Both" });
                    else if (installedProfile == "Standalone")
                        profile.Items.AddRange(new object[] { "Standalone", "Both" });
                    else if (installedProfile == "Both")
                        profile.Items.Add("Both");
                    else
                        throw new InvalidOperationException("Installed HyperWatch monitoring profile is unsupported: " + installedProfile);
                }
                else
                {
                    profile.Items.AddRange(new object[] { "Cluster", "Standalone", "Both" });
                }

                if (!profile.Items.Contains(installedProfile))
                    throw new InvalidOperationException("Installed HyperWatch monitoring profile is unavailable in this Setup action.");
                profile.SelectedItem = installedProfile;
            }
            finally
            {
                profile.EndUpdate();
            }
        }

        private void SetLifecycleFieldsReadOnly(bool readOnly)
        {
            installPath.ReadOnly = readOnly;
            dataPath.ReadOnly = readOnly;
            siteName.ReadOnly = readOnly;
            hostName.ReadOnly = readOnly;
            appPoolName.ReadOnly = readOnly;
            sitePath.ReadOnly = readOnly;
            if (!readOnly)
            {
                profile.Enabled = true;
                certificate.Enabled = true;
                createLocalCertificate.Enabled = true;
                allowUntrustedSelfSigned.Enabled = true;
            }
        }

        private void RebuildPageOrder()
        {
            string selected = SelectedAction();
            if (selected == "Install")
                activePageOrder = InstallOrder();
            else if (selected == "Modify")
                activePageOrder = new List<int> { 0, 1, 3, 5, 6, 7, 8 };
            else if (selected == "Repair")
                activePageOrder = new List<int> { 0, 5, 6, 7, 8 };
            else if (selected == "Uninstall")
                activePageOrder = new List<int> { 0, 6, 7, 8 };
            else if (selected == "Resume")
                activePageOrder = new List<int> { 0, 5, 6, 7, 8 };
            else
                activePageOrder = new List<int> { 0 };
            activePosition = 0;
            RebuildSidebar();
            ShowPage(0);
        }

        private static List<int> InstallOrder()
        {
            return new List<int> { 0, 1, 2, 3, 4, 5, 6, 7, 8 };
        }

        private async Task NextAsync()
        {
            if (busy) return;
            PageKind current = CurrentPageKind();
            if (current == PageKind.SystemCheck && !assessmentReady)
            {
                await RunSystemCheckAsync();
                return;
            }
            if (current == PageKind.Review)
            {
                await ExecuteSetupAsync();
                return;
            }
            if (current == PageKind.Complete)
            {
                if (launchHyperWatch.Visible && launchHyperWatch.Checked) OpenHyperWatch();
                Close();
                return;
            }

            Navigate(1);
            if (CurrentPageKind() == PageKind.SystemCheck && !assessmentReady)
                await RunSystemCheckAsync();
            if (CurrentPageKind() == PageKind.Review)
                BuildReview();
        }

        private void Navigate(int delta)
        {
            int next = activePosition + delta;
            if (next < 0 || next >= activePageOrder.Count) return;
            activePosition = next;
            ShowPage(activePosition);
        }

        private void ShowPage(int position)
        {
            for (int i = 0; i < pages.Count; i++) pages[i].Visible = false;
            if (position < 0 || position >= activePageOrder.Count) return;
            var selectedPage = pages[activePageOrder[position]];
            selectedPage.Visible = true;
            selectedPage.BringToFront();
            UpdateSidebar();
            UpdateNavigation();
            // A newly selected wizard step must open at its first field.
            // At high DPI Windows may retain an offscreen child-focus scroll.
            foreach (ScrollableControl scroll in selectedPage.Controls.OfType<ScrollableControl>())
            {
                if (scroll.AutoScroll) scroll.AutoScrollPosition = Point.Empty;
            }
        }

        private void RebuildSidebar()
        {
            sidebar.Controls.Clear();
            stepLabels.Clear();
            string[] names = { "Welcome", "Monitoring", "Installation", "Web Access", "Administrator", "System Check", "Review", "Progress", "Result" };
            int y = 6;
            for (int i = 0; i < activePageOrder.Count; i++)
            {
                int page = activePageOrder[i];
                var label = new Label {
                    Text = (i + 1).ToString() + "   " + names[page],
                    AutoSize = false,
                    Width = 168,
                    Height = 32,
                    Location = new Point(4, y),
                    Padding = new Padding(4, 7, 2, 2),
                    ForeColor = TextMuted
                };
                sidebar.Controls.Add(label);
                stepLabels.Add(label);
                y += 36;
            }
            UpdateSidebar();
        }

        private void UpdateSidebar()
        {
            for (int i = 0; i < stepLabels.Count; i++)
            {
                bool current = i == activePosition;
                stepLabels[i].BackColor = current ? Color.White : Color.Transparent;
                stepLabels[i].ForeColor = current ? Accent : TextMuted;
                stepLabels[i].Font = new Font("Segoe UI", 9F, current ? FontStyle.Bold : FontStyle.Regular);
            }
        }

        private void UpdateNavigation()
        {
            PageKind current = CurrentPageKind();
            gatewayMode.Enabled = !busy && (SelectedAction() == "Install" || SelectedAction() == "Modify");
            externalGatewayUrl.Enabled = gatewayMode.Enabled && GatewayModeForCurrentPlan() == "External";
            backButton.Enabled = !busy && activePosition > 0 && current != PageKind.Progress;
            cancelButton.Enabled = !busy && current != PageKind.Complete;
            nextButton.Enabled = !busy && action.Items.Count > 0;

            if (current == PageKind.SystemCheck)
            {
                nextButton.Text = assessmentReady ? "Next" : "Recheck";
                if (!assessmentReady) nextButton.Enabled = !busy;
            }
            else if (current == PageKind.Review)
            {
                string reviewAction = SelectedAction();
                nextButton.Text = failedInstallCleanup ? "Clean up"
                    : reviewAction == "Uninstall" ? "Uninstall"
                    : reviewAction == "Repair" ? "Repair"
                    : reviewAction == "Modify" ? "Modify"
                    : reviewAction == "Resume" ? "Resume"
                    : "Install";
            }
            else if (current == PageKind.Complete)
            {
                nextButton.Text = "Close";
                nextButton.Enabled = true;
                cancelButton.Enabled = false;
                backButton.Text = retryAvailable ? "Try again" : "Back";
                backButton.Enabled = retryAvailable && !busy;
            }
            else
            {
                nextButton.Text = "Next";
            }
            if (current != PageKind.Complete) backButton.Text = "Back";

            if (current == PageKind.Progress)
            {
                nextButton.Enabled = false;
                backButton.Enabled = false;
                cancelButton.Enabled = false;
            }
        }

        private PageKind CurrentPageKind()
        {
            if (activePageOrder.Count == 0 || activePosition < 0 || activePosition >= activePageOrder.Count)
                return PageKind.Welcome;
            return (PageKind)activePageOrder[activePosition];
        }

        private async Task RunSystemCheckAsync()
        {
            if (busy) return;
            int revision = planRevision;
            int generation = BeginAssessment();
            try
            {
                Dictionary<string, object> root = await RunAssessmentProcessAsync(false);
                RenderAssessment(Dict(root, "assessment"), generation, revision);
            }
            catch
            {
                RenderAssessmentError(generation, revision);
            }
            finally { FinishAssessment(generation); }
        }

        private int BeginAssessment()
        {
            assessmentGeneration++;
            busy = true;
            assessmentReady = false;
            assessmentJson = string.Empty;
            microsoftPrerequisites = new string[0];
            systemChecks.Controls.Clear();
            RenderSystemMessage("Checking the selected HyperWatch plan...", "working");
            UpdateNavigation();
            return assessmentGeneration;
        }

        private bool CurrentAssessment(int generation, int revision)
        {
            return !IsDisposed && !Disposing && generation == assessmentGeneration && revision == planRevision;
        }

        private void RenderAssessmentError(int generation, int revision)
        {
            if (!CurrentAssessment(generation, revision)) return;
            assessmentReady = false;
            assessmentJson = string.Empty;
            microsoftPrerequisites = new string[0];
            RenderSystemMessage("System Check could not complete. Select Recheck to try again. No installation was started by this check.", "error");
        }

        private void FinishAssessment(int generation)
        {
            if (IsDisposed || Disposing || generation != assessmentGeneration) return;
            busy = false;
            UpdateNavigation();
        }

        private void RenderAssessment(Dictionary<string, object> assessment, int generation, int revision)
        {
            if (!CurrentAssessment(generation, revision)) return;
            var gateway = Dict(assessment, "gatewayPlan");
            string selectedMode = GatewayModeForCurrentPlan();
            string selectedAction = SelectedAction() == "Resume" ? pendingAction : SelectedAction();
            var diagnostic = Dict(gateway, "diagnostic");
            PackageGatewayProof proof;
            bool prepared = selectedMode == "LocalManagedWsl" && (selectedAction == "Install" || selectedAction == "Modify") &&
                Text(gateway, "status") == "Prepared" && Text(gateway, "execution") == "NativeManaged" &&
                gatewayAssessmentProofs.TryGetValue(assessment, out proof) && proof.Generation == generation && proof.Revision == revision && proof.Matches(Dict(gateway, "packageSelection"));
            bool external = selectedMode == "External" && Text(gateway, "status") == "AwaitingAdminPairing" &&
                Text(gateway, "externalGatewayUrl") == ExternalGatewayEndpointForCurrentPlan();
            bool gatewayAllowed = selectedMode == "CoreOnly" || selectedMode == "Preserve" || external || prepared;
            // JSON alone cannot authorize local preparation. The exact returned
            // assessment must retain this process's verified-snapshot binding.
            // Preparation still cannot assert gateway or guest readiness.
            if (!assessment.ContainsKey("ok") || !(assessment["ok"] is bool) ||
                Text(assessment, "action") != selectedAction || Text(gateway, "action") != selectedAction ||
                Text(gateway, "requestedMode") != selectedMode ||
                !gateway.ContainsKey("installationAllowed") || !(gateway["installationAllowed"] is bool) ||
                Bool(gateway, "installationAllowed") != gatewayAllowed ||
                !gateway.ContainsKey("gatewayReady") || !(gateway["gatewayReady"] is bool) || Bool(gateway, "gatewayReady") ||
                !diagnostic.ContainsKey("gatewayReady") || !(diagnostic["gatewayReady"] is bool) || Bool(diagnostic, "gatewayReady") ||
                Text(diagnostic, "preparationStatus") != (prepared ? "VerifiedPackageBytes" : "NotExecuted") ||
                Text(diagnostic, "message").Length == 0 || Text(diagnostic, "nextAction").Length == 0)
            {
                RenderAssessmentError(generation, revision);
                return;
            }
            assessmentJson = new JavaScriptSerializer().Serialize(assessment);
            bool ok = Bool(assessment, "ok");
                object[] checks = ArrayValue(assessment, "checks");
                var typedChecks = checks.OfType<Dictionary<string, object>>().ToList();
                var gatewayChecks = typedChecks.Where(check => Text(check, "id") == "gateway-admission").ToList();
                if (!assessment.ContainsKey("checks") || typedChecks.Count != checks.Length || gatewayChecks.Count != 1 ||
                    Text(gatewayChecks[0], "state") != (gatewayAllowed ? "ready" : "blocking") ||
                    typedChecks.Any(check => !new[] { "ready", "blocking", "setup-action", "external-review" }.Contains(Text(check, "state"))) ||
                    (!gatewayAllowed && ok))
                {
                    RenderAssessmentError(generation, revision);
                    return;
                }
                var blockers = typedChecks.Where(check => Text(check, "state") == "blocking").ToList();
                microsoftPrerequisites = typedChecks.Where(check =>
                    Text(check, "state") == "setup-action" &&
                    new[] { "iis-rewrite", "iis-arr", "wsl-runtime" }.Contains(Text(check, "id")))
                    .Select(check => Text(check, "name")).ToArray();
                systemChecks.Controls.Clear();
                assessmentReady = ok && blockers.Count == 0 && gatewayAllowed;
                systemChecks.Controls.Add(CheckSummary("Browser RDP: " + Text(diagnostic, "message") + Environment.NewLine + Text(diagnostic, "nextAction"),
                    gatewayAllowed ? TextMuted : Color.FromArgb(161, 39, 39)));
                if (!assessmentReady)
                {
                    var summary = new StringBuilder();
                    summary.AppendLine(blockers.Count + " blocking prerequisite(s). Fix these, then select Recheck:");
                    foreach (var check in blockers)
                    {
                        summary.AppendLine("- " + Text(check, "name") + ": " + Text(check, "current"));
                        string fix = Text(check, "remediation");
                        if (!string.IsNullOrWhiteSpace(fix)) summary.AppendLine("  Fix: " + fix);
                    }
                    if (blockers.Count == 0) summary.AppendLine("Assessment did not provide a usable OK result. Review diagnostic details.");
                    systemChecks.Controls.Add(CheckSummary(summary.ToString(), Color.FromArgb(161, 39, 39)));
                }
                else
                {
                    systemChecks.Controls.Add(CheckSummary("No blocking prerequisites. Review Setup actions and external items below, then continue.", Color.FromArgb(35, 139, 82)));
                }
                // Blocking rows appear first; never hide the reasons beneath ready checks.
                foreach (var check in typedChecks.OrderBy(check => Text(check, "state") == "blocking" ? 0
                    : Text(check, "state") == "setup-action" ? 1
                    : Text(check, "state") == "external-review" ? 2 : 3))
                    systemChecks.Controls.Add(CheckRow(check));
        }

        private bool fittingSystemCheckRows;
        private void FitSystemCheckRows()
        {
            if (fittingSystemCheckRows || systemChecks.IsDisposed) return;
            fittingSystemCheckRows = true;
            try
            {
                int available = Math.Max(1, systemChecks.ClientSize.Width -
                    systemChecks.Padding.Horizontal - 16);
                foreach (Control row in systemChecks.Controls)
                {
                    if (row.Width != available) row.Width = available;
                }

                // Let the outer Setup body scroll through every check instead
                // of clipping checks inside a second scrolling region.
                int required = systemChecks.Controls.Count == 0 ? 365 :
                    systemChecks.Controls.Cast<Control>().Max(row =>
                        row.Bottom + row.Margin.Bottom) + 8;
                int height = Math.Max(365, required);
                if (systemChecks.Height != height) systemChecks.Height = height;
            }
            finally { fittingSystemCheckRows = false; }
        }

        private Control CheckRow(Dictionary<string, object> check)
        {
            string state = Text(check, "state");
            Color bar = state == "ready" ? Color.FromArgb(35, 139, 82)
                : state == "setup-action" ? Accent
                : state == "blocking" ? Color.FromArgb(190, 49, 49)
                : Color.FromArgb(176, 117, 24);

            var row = new Panel {
                Width = 650,
                Height = 76,
                BackColor = Color.White,
                Margin = new Padding(0, 0, 0, 8)
            };
            row.Paint += delegate(object sender, PaintEventArgs e)
            {
                using (var pen = new Pen(Border)) e.Graphics.DrawRectangle(pen, 0, 0, row.Width - 1, row.Height - 1);
                using (var brush = new SolidBrush(bar)) e.Graphics.FillRectangle(brush, 0, 0, 5, row.Height);
            };
            var title = new Label {
                Text = Text(check, "name"),
                Font = new Font("Segoe UI Semibold", 9F),
                ForeColor = TextPrimary,
                AutoSize = true,
                Location = new Point(16, 10)
            };
            var current = new Label {
                Text = Text(check, "current"),
                ForeColor = TextMuted,
                AutoSize = false,
                Width = 610,
                Height = 22,
                Location = new Point(16, 32),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };
            var guidance = Text(check, "remediation");
            Label rem=null;
            if (guidance.Length > 0)
            {
                rem = new Label {
                    Text = guidance,
                    ForeColor = bar,
                    AutoSize = false,
                    Width = 610,
                    Height = 18,
                    Location = new Point(16, 52),
                    Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                    AutoEllipsis = true
                };
                row.Controls.Add(rem);
            }
            row.Controls.Add(title);
            row.Controls.Add(current);
            bool fittingRow=false;
            row.Layout += delegate {
                if(fittingRow)return;
                fittingRow=true;
                try {
                    int width=Math.Max(1,row.ClientSize.Width-32);
                    title.AutoSize=false;
                    foreach(Label label in new[]{title,current,rem}){
                        if(label==null)continue;
                        label.Width=width;
                        label.AutoEllipsis=false;
                        label.Height=TextRenderer.MeasureText(label.Text,label.Font,
                            new Size(width,int.MaxValue),TextFormatFlags.WordBreak).Height+4;
                    }
                    title.Top=10;
                    current.Top=title.Bottom+4;
                    if(rem!=null)rem.Top=current.Bottom+4;
                    row.Height=(rem==null?current.Bottom:rem.Bottom)+12;
                }finally{fittingRow=false;}
            };
            return row;
        }

        private void RenderSystemMessage(string text, string kind)
        {
            systemChecks.Controls.Clear();
            Color color = kind == "error" ? Color.FromArgb(161, 39, 39)
                : kind == "warning" ? Color.FromArgb(143, 79, 0)
                : TextMuted;
            systemChecks.Controls.Add(CheckSummary(text, color));
        }

        private Control CheckSummary(string text, Color color)
        {
            var summary = new Label {
                Text = text,
                ForeColor = color,
                AutoSize = false,
                Width = 650,
                Height = 60,
                Padding = new Padding(10),
                BackColor = SurfaceMuted
            };
            bool fitting = false;
            summary.Layout += delegate {
                if (fitting) return;
                fitting = true;
                try {
                    int width = Math.Max(1, summary.ClientSize.Width - summary.Padding.Horizontal - 4);
                    int required = TextRenderer.MeasureText(summary.Text, summary.Font,
                        new Size(width, int.MaxValue), TextFormatFlags.WordBreak).Height + summary.Padding.Vertical + 8;
                    if (summary.Height != Math.Max(60, required)) summary.Height = Math.Max(60, required);
                } finally { fitting = false; }
            };
            return summary;
        }

        private void BuildReview()
        {
            string selected = SelectedAction();
            string actualAction = selected == "Resume" ? pendingAction : selected;
            string mode = GatewayModeForCurrentPlan();
            var b = new StringBuilder();
            b.AppendLine("Action");
            b.AppendLine("  " + DisplayAction());
            b.AppendLine();
            if (failedInstallCleanup)
            {
                b.AppendLine("Setup will recheck ownership and remove the verified leftovers from the failed install.");
                b.AppendLine("The original Setup records and logs will be archived. Windows prerequisites and application data are outside this cleanup.");
                reviewBox.Text = b.ToString();
                removeData.Visible = false;
                removePrereqs.Visible = false;
                return;
            }
            b.AppendLine("Browser RDP gateway");
            b.AppendLine("  " + mode);
            if (mode == "External")
            {
                b.AppendLine("  Selected endpoint: " + ExternalGatewayEndpointForCurrentPlan());
                b.AppendLine("  Awaiting Admin pairing. Browser RDP stays disabled until endpoint review, saved gateway check and explicit Enable. External host and guest readiness are not claimed.");
            }
            else if (mode == "LocalManagedWsl")
            {
                b.AppendLine("  Setup will provision the restricted Windows gateway account and local WSL runtime from the verified package, then check native gateway startup.");
                b.AppendLine("  Browser RDP readiness and a connection to a real guest require separate validation.");
            }
            else if (mode == "CoreOnly")
                b.AppendLine("  Setup will install or maintain monitoring without provisioning a local gateway or changing browser RDP settings.");
            else b.AppendLine("  Runtime policy unchanged. No gateway installation or readiness is claimed.");
            if (selected == "Uninstall")
            {
                b.AppendLine();
                b.AppendLine("Application data");
                b.AppendLine("  " + dataPath.Text);
                b.AppendLine("  Retained unless you select Delete HyperWatch application data below.");
                b.AppendLine("  Retained data prevents a fresh Install at the same data path.");
            }
            if (selected != "Uninstall")
            {
                if (actualAction == "Install" || actualAction == "Modify" || selected == "Resume")
                {
                    b.AppendLine();
                    b.AppendLine("Monitoring");
                    b.AppendLine("  " + Convert.ToString(profile.SelectedItem));
                }
                b.AppendLine();
                b.AppendLine("Application");
                b.AppendLine("  " + installPath.Text);
                b.AppendLine("  Data: " + dataPath.Text);
                b.AppendLine();
                b.AppendLine("Web access");
                b.AppendLine("  https://" + hostName.Text.Trim() + "/");
                b.AppendLine("  IIS site: " + siteName.Text);
                b.AppendLine("  Application pool: " + appPoolName.Text);
                b.AppendLine("  Site path: " + sitePath.Text);
                var cert = certificate.SelectedItem as CertificateItem;
                if (cert != null) b.AppendLine("  Certificate: " + cert.Subject + " / " + cert.Thumbprint);
                else if (selected == "Resume") b.AppendLine("  Certificate thumbprint: " + CertificateThumbprintForCurrentPlan());
                if (allowUntrustedSelfSigned.Checked) b.AppendLine("  Self-signed certificate trust is allowed for this thumbprint. Clients must establish trust separately.");
            }
            if (actualAction == "Install")
            {
                b.AppendLine();
                b.AppendLine("Initial administrator");
                b.AppendLine("  " + bootstrapAdmin.Text);
            }
            b.AppendLine();
            b.AppendLine("System Check");
            if (microsoftPrerequisites.Length != 0)
                b.AppendLine("  Microsoft prerequisites: " + string.Join(", ", microsoftPrerequisites) +
                    ". Setup can acquire and verify them. WSL requires a separate licensing-material review and installation choice; IIS retains Microsoft's own license dialogs.");
            b.AppendLine(assessmentReady ? "  Ready to continue. Reviewed Setup actions and external-review items are shown on the System Check page." : "  Not current. Return to System Check.");

            reviewBox.Text = b.ToString();
            removeData.Visible = selected == "Uninstall";
            removePrereqs.Visible = selected == "Uninstall";
        }

        private async Task ExecuteSetupAsync()
        {
            if (!assessmentReady && SelectedAction() != "Uninstall")
            {
                MessageBox.Show(this, "Run System Check again before continuing.", "HyperWatch Setup", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string offlinePrerequisiteDirectory = string.Empty;
            bool allowMicrosoftPrerequisiteUi = microsoftPrerequisites.Length != 0 && SelectedAction() != "Uninstall";
            if (allowMicrosoftPrerequisiteUi)
            {
                DialogResult choice = MessageBox.Show(this,
                    "Missing Microsoft prerequisites: " + string.Join(", ", microsoftPrerequisites) + "." +
                    Environment.NewLine + Environment.NewLine +
                    "Setup will verify the exact Microsoft files. Before WSL installation it shows the WSL project license and the MSI's third-party notice with a separate Install or Cancel choice; that MSI has no license-agreement page. Review any IIS license prompts in Microsoft's installers. Downloading or approving machine changes is not license acceptance. Prerequisites you install remain administrator-managed." +
                    Environment.NewLine + Environment.NewLine +
                    "Downloading needs internet access to download.microsoft.com (IIS modules) and github.com (WSL). It can take several minutes on a slow connection; Setup shows each download's progress." +
                    Environment.NewLine + Environment.NewLine +
                    "Yes: download directly from Microsoft. No: select a folder of Microsoft files you already acquired. Cancel: return to Setup.",
                    "Microsoft prerequisite acquisition", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button3);
                if (choice == DialogResult.Cancel) return;
                if (choice == DialogResult.No)
                {
                    while (true)
                    {
                        using (var folder = new FolderBrowserDialog {
                            Description = "Select the folder containing the independently acquired Microsoft MSI files.",
                            ShowNewFolderButton = false
                        })
                        {
                            if (folder.ShowDialog(this) != DialogResult.OK) return;
                            offlinePrerequisiteDirectory = folder.SelectedPath;
                        }
                        // Setup verifies each exact file later; this only catches a folder with no MSI at all.
                        bool hasMsi;
                        try { hasMsi = Directory.EnumerateFiles(offlinePrerequisiteDirectory, "*.msi", SearchOption.TopDirectoryOnly).Any(); }
                        catch (Exception) { hasMsi = false; }
                        if (hasMsi) break;
                        if (MessageBox.Show(this,
                                "The selected folder has no .msi files. Choose the folder that holds the Microsoft files for: " +
                                string.Join(", ", microsoftPrerequisites) + ".",
                                "Microsoft prerequisite files", MessageBoxButtons.RetryCancel, MessageBoxIcon.Warning) != DialogResult.Retry)
                            return;
                    }
                }
            }

            busy = true;
            detailsBox.Clear();
            HideDownloadProgress();
            progressStage.Text = "Validating package...";
            int progressIndex = activePageOrder.IndexOf((int)PageKind.Progress);
            activePosition = progressIndex;
            ShowPage(activePosition);

            string snapshot = null;
            Task<Tuple<int,string>> processTask = null;
            Exception setupFailure = null;
            try
            {
                snapshot = await Task.Run(delegate { return CreateVerifiedPackageSnapshot(SourceRoot()); });
                trustedSourcePath = snapshot;
                string runId = Guid.NewGuid().ToString("N");
                string actualAction = SelectedAction() == "Resume" ? pendingAction : SelectedAction();
                string sourceCommit = PackageSourceCommit(snapshot);
                string progressPath = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "HyperWatch-Setup","progress",runId + ".jsonl");
                if (actualAction == "Uninstall" && (removeData.Checked || failedInstallCleanup))
                    progressPath = Path.Combine(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)),
                        "HyperWatch-Uninstall-Evidence", runId, runId + ".jsonl");

                progressStage.Text = "Applying HyperWatch lifecycle changes...";
                AppendDetail("Setup started: " + actualAction + ".");
                if (allowMicrosoftPrerequisiteUi && offlinePrerequisiteDirectory.Length == 0)
                    AppendDetail("Microsoft prerequisites will be downloaded. This needs internet access and can take several minutes.");
                string downloadStatusPath = Path.Combine(Path.GetDirectoryName(progressPath), runId + ".download.json");
                var args = BuildSetupArguments(snapshot, runId);
                if (allowMicrosoftPrerequisiteUi)
                {
                    args.Add("-AllowMicrosoftPrerequisiteUi");
                    if (offlinePrerequisiteDirectory.Length != 0)
                    {
                        args.Add("-AdministratorPrerequisiteDirectory");
                        args.Add(offlinePrerequisiteDirectory);
                    }
                }
                processTask = RunPowerShellAsync(args, snapshot);

                int lastSequence = 0;
                Dictionary<string, object> latest = null;
                var newRecords = new List<Dictionary<string, object>>();
                var runClock = Stopwatch.StartNew();
                var quietClock = Stopwatch.StartNew();
                while (!processTask.IsCompleted)
                {
                    await Task.WhenAny(processTask, Task.Delay(250));
                    newRecords.Clear();
                    Dictionary<string, object> next = null;
                    // Setup moves this file when it archives diagnostics. Read it on the next pass.
                    try { next = ReadLatestProgress(progressPath, runId, actualAction, sourceCommit, ref lastSequence, true, newRecords); }
                    catch (IOException) { newRecords.Clear(); }
                    catch (UnauthorizedAccessException) { newRecords.Clear(); }
                    foreach (var record in newRecords) AppendProgressDetail(record);
                    if (newRecords.Count != 0) quietClock.Restart();
                    else if (quietClock.Elapsed.TotalSeconds >= 30)
                    {
                        // Some steps (Windows features, the gateway) run for minutes
                        // without a new record. Show that Setup is still working.
                        string current = latest == null ? "Setup" : ProgressStageName(Text(latest,"stage"));
                        AppendDetail("Still working: " + current + " (" + ((int)runClock.Elapsed.TotalMinutes) + " min " + runClock.Elapsed.Seconds.ToString("00") + " s elapsed).");
                        quietClock.Restart();
                    }
                    if (next != null)
                    {
                        latest = next;
                        progressStage.Text = ProgressStageText(Text(next,"stage"),Text(next,"message"));
                        string log = Text(next,"logPath");
                        if (!string.IsNullOrWhiteSpace(log)) lastLogPath = log;
                    }
                    ShowDownloadProgress(downloadStatusPath);
                }

                Tuple<int,string> result = await processTask;
                HideDownloadProgress();
                newRecords.Clear();
                Dictionary<string, object> terminal = ReadLatestProgress(
                    progressPath, runId, actualAction, sourceCommit, ref lastSequence, false, newRecords);
                foreach (var record in newRecords) AppendProgressDetail(record);
                if (!string.IsNullOrWhiteSpace(result.Item2))
                    AppendDetail("Setup output:" + Environment.NewLine + result.Item2.TrimEnd());
                if (terminal != null) latest = terminal;
                if (latest == null)
                    throw new InvalidOperationException("Setup process exited without a valid structured progress record.");

                string terminalState = Text(latest,"state");
                if (!new[] {"success","failure","restart-required"}.Contains(terminalState))
                    throw new InvalidOperationException("Setup process exited without a valid terminal result for this run.");

                string terminalMessage = Text(latest,"message");
                string terminalLog = Text(latest,"logPath");
                if (!string.IsNullOrWhiteSpace(terminalLog)) lastLogPath = terminalLog;

                if (terminalState == "restart-required")
                {
                    string reopen;
                    try
                    {
                        ResumeTaskBinding resume = RetainVerifiedPackageForResume(snapshot);
                        snapshot = resume.PackagePath;
                        RegisterResumeAfterRestart(resume);
                        // The task owns this protected package until its launcher stages
                        // a fresh verified copy after reboot. Do not remove it below.
                        snapshot = null;
                        AppendDetail("Setup will reopen automatically after the restart, when you sign in, to finish the " + actualAction + ".");
                        reopen = "The install resumes after the restart to complete. When you sign in again, HyperWatch Setup reopens by itself: select Resume and choose Next.";
                    }
                    catch (Exception ex)
                    {
                        AppendDetail("Setup could not arrange to reopen after the restart: " + ex.Message);
                        reopen = "The install resumes after the restart to complete. When you sign in again, open HyperWatch Setup, select Resume and choose Next.";
                    }
                    ShowResult(false,
                        "Restart required to finish",
                        (string.IsNullOrWhiteSpace(terminalMessage)
                            ? "Windows prerequisites require a restart."
                            : terminalMessage) + Environment.NewLine + Environment.NewLine + reopen +
                        " HyperWatch is not installed until Setup shows the final result.");
                    restartNowButton.Visible = true;
                    body_PerformResultLayout();
                }
                else if (terminalState == "failure" || result.Item1 != 0)
                {
                    string failedStage = ProgressStageName(Text(latest,"stage"));
                    string rollbackState = Text(latest,"rollbackState");
                    if (string.IsNullOrWhiteSpace(rollbackState)) rollbackState = "unknown";
                    string logDetail = string.IsNullOrWhiteSpace(lastLogPath) ? string.Empty : Environment.NewLine + "Setup log: " + lastLogPath;
                    retryAvailable = actualAction == "Install" && rollbackState == "proven";
                    if (retryAvailable) logDetail += Environment.NewLine + "Nothing was left installed. Choose Try again to start over with the same choices; create or select the HTTPS certificate again on Web Access.";
                    ShowResult(false,
                        "HyperWatch Setup did not complete",
                        "Failed stage: " + failedStage + Environment.NewLine +
                        "Rollback state: " + rollbackState + Environment.NewLine +
                        (string.IsNullOrWhiteSpace(terminalMessage)
                            ? "The lifecycle transaction failed. Review the setup log before making additional changes."
                            : terminalMessage) + logDetail);
                }
                else
                {
                    ShowSuccessfulResult(actualAction, latest);
                }
            }
            catch (Exception ex) { setupFailure = ex; }
            if (setupFailure != null)
            {
                HideDownloadProgress();
                AppendDetail(setupFailure.Message);
                if (processTask != null && !processTask.IsCompleted)
                {
                    // The Setup process still runs from the snapshot. Never remove it underneath.
                    progressStage.Text = "Waiting for the running Setup process to finish...";
                    try { await processTask; } catch (Exception processError) { AppendDetail(processError.Message); }
                }
                ShowResult(false, "HyperWatch Setup could not continue", setupFailure.Message);
            }
            if (snapshot != null)
            {
                try { await Task.Run(delegate { DeleteProtectedPackageSnapshot(snapshot); }); }
                catch (Exception ex) { AppendDetail("Package staging cleanup: " + ex.Message); }
            }
            trustedSourcePath = null;
            busy = false;
            UpdateNavigation();
        }

        private async Task RetryAfterProvenRollbackAsync()
        {
            // Rollback removed what this run created, including a certificate Setup made,
            // so lifecycle state and certificates are read again before the first page.
            retryAvailable = false;
            int keptProfile = profile.SelectedIndex, keptGateway = gatewayMode.SelectedIndex;
            string keptExternalUrl = externalGatewayUrl.Text;
            assessmentReady = false;
            await DiscoverActionsAsync();
            if (SelectedAction() == "Install")
            {
                if (keptProfile >= 0 && keptProfile < profile.Items.Count) profile.SelectedIndex = keptProfile;
                if (keptGateway >= 0 && keptGateway < gatewayMode.Items.Count) gatewayMode.SelectedIndex = keptGateway;
                externalGatewayUrl.Text = keptExternalUrl;
            }
            LoadCertificates();
            activePosition = 0;
            ShowPage(activePosition);
        }

        private void OpenHyperWatch()
        {
            try {
                string url = "https://" + hostName.Text.Trim() + "/";
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            catch (Exception ex) {
                MessageBox.Show(this, "Could not launch HyperWatch: " + ex.Message,
                    "HyperWatch Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ShowSuccessfulResult(string completedAction, Dictionary<string, object> progress)
        {
            object message;
            if (Text(progress, "stage") != "complete" || Text(progress, "state") != "success" ||
                !progress.TryGetValue("message", out message) || string.IsNullOrWhiteSpace(message as string))
                throw new InvalidOperationException("Setup exited without a successful completion record for this run.");

            if (completedAction == "Uninstall")
            {
                if (failedInstallCleanup)
                {
                    ShowResult(true, "Failed install cleaned up", (string)message);
                    return;
                }
                string data = removeData.Checked
                    ? "HyperWatch application data was deleted from " + dataPath.Text + ". Recorded Setup-owned backups and auxiliary storage were removed. Recovery logs are retained outside ProgramData."
                    : "HyperWatch application data was retained at " + dataPath.Text + ". A fresh Install requires an empty data path; retained data is not automatically reused.";
                string prerequisites = removePrereqs.Checked
                    ? "Setup-owned prerequisites were removed where safe; shared prerequisites were preserved. See the setup log for details."
                    : "Setup-owned prerequisites were retained.";
                ShowResult(true, "HyperWatch was uninstalled", data + Environment.NewLine + prerequisites + Environment.NewLine +
                    "Unused Setup-generated certificates were removed. Pre-existing certificates and unowned storage are preserved.");
                return;
            }

            ShowResult(true, "HyperWatch Setup completed",
                (string)message + Environment.NewLine + "HyperWatch URL: https://" + hostName.Text.Trim() + "/");
        }

        private void ShowResult(bool success, string title, string text)
        {
            resultTitle.Text = title;
            resultTitle.ForeColor = success ? Color.FromArgb(35, 139, 82) : Color.FromArgb(161, 39, 39);
            resultText.Text = text;
            logLink.Visible = !string.IsNullOrWhiteSpace(lastLogPath);
            bool canOpenHyperWatch = success && SelectedAction() != "Uninstall";
            openHyperWatchLink.Visible = canOpenHyperWatch;
            launchHyperWatch.Checked = false;
            launchHyperWatch.Visible = canOpenHyperWatch;
            restartNowButton.Visible = false;
            int complete = activePageOrder.IndexOf((int)PageKind.Complete);
            activePosition = complete;
            ShowPage(activePosition);
        }

        private List<string> BuildSetupArguments(string snapshot, string runId)
        {
            string selected = SelectedAction();
            string actualAction = selected == "Resume" ? pendingAction : selected;
            var args = new List<string> {
                "-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass",
                "-File",Path.Combine(snapshot,"scripts","Setup-HyperWatch.ps1"),
                "-Action",actualAction,
                "-SourcePath",snapshot,
                "-RunId",runId,
                "-InstallPath",installPath.Text,
                "-DataPath",dataPath.Text
            };
            args.Add("-GatewayMode"); args.Add(GatewayModeForCurrentPlan());
            if (GatewayModeForCurrentPlan() == "External")
            {
                args.Add("-ExternalGatewayUrl"); args.Add(ExternalGatewayEndpointForCurrentPlan());
            }

            if (actualAction == "Uninstall")
            {
                if (failedInstallCleanup)
                {
                    args.Add("-CleanupFailedInstall");
                    return args;
                }
                if (removeData.Checked) args.Add("-RemoveData");
                if (removePrereqs.Checked) args.Add("-RemoveOwnedPrerequisites");
                return args;
            }

            if (actualAction != "Repair" || selected == "Resume")
            {
                args.Add("-MonitoringProfile");
                args.Add(Convert.ToString(profile.SelectedItem));
            }
            args.Add("-SiteName"); args.Add(siteName.Text);
            args.Add("-HostName"); args.Add(hostName.Text);
            args.Add("-CertificateThumbprint"); args.Add(CertificateThumbprintForCurrentPlan());
            if (allowUntrustedSelfSigned.Checked && actualAction == "Install")
                args.Add("-AllowUntrustedSelfSignedCertificate");
            args.Add("-IisAppPoolName"); args.Add(appPoolName.Text);
            args.Add("-IisSitePath"); args.Add(sitePath.Text);
            args.Add("-ConfirmPrerequisiteChanges");
            if (actualAction == "Install")
            {
                args.Add("-BootstrapAdministrator");
                args.Add(bootstrapAdmin.Text);
            }
            return args;
        }

        private static string PackageSourceCommit(string snapshot)
        {
            string path = Path.Combine(snapshot,"PACKAGE-MANIFEST.json");
            if (!File.Exists(path)) throw new InvalidOperationException("Verified package manifest is missing.");
            var serializer = new JavaScriptSerializer { MaxJsonLength = 1024 * 1024 };
            var manifest = serializer.DeserializeObject(File.ReadAllText(path)) as Dictionary<string, object>;
            if (manifest == null) throw new InvalidOperationException("Verified package manifest is invalid.");
            string sourceCommit = Text(manifest,"sourceCommit").ToLowerInvariant();
            if (sourceCommit.Length != 40 || sourceCommit.Any(c => !Uri.IsHexDigit(c)))
                throw new InvalidOperationException("Verified package source commit is invalid.");
            return sourceCommit;
        }

        private static string ProgressStageName(string stage)
        {
            var names = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase) {
                {"package-validation","Validating package"},
                {"prerequisites","Configuring prerequisites"},
                {"iis-https","Configuring IIS and HTTPS"},
                {"application-install","Installing HyperWatch"},
                {"gateway-install","Installing gateway"},
                {"application-maintenance","Maintaining HyperWatch"},
                {"uninstall","Removing HyperWatch"},
                {"validation","Validating installation"},
                {"complete","Completing Setup"}
            };
            string name;
            return names.TryGetValue(stage ?? string.Empty, out name) ? name : "Working";
        }

        private static string ProgressStageText(string stage, string message)
        {
            string name = ProgressStageName(stage);
            return string.IsNullOrWhiteSpace(message) ? name + "..." : name + " — " + message;
        }

        private void body_PerformResultLayout()
        {
            if (restartNowButton.Parent != null) restartNowButton.Parent.PerformLayout();
        }

        private void RestartNow()
        {
            if (MessageBox.Show(this,
                "Restart this server now?" + Environment.NewLine + Environment.NewLine +
                "Save your work in other programs first. After you sign in again, HyperWatch Setup reopens: select Resume to complete the install.",
                "HyperWatch Setup", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
            try
            {
                var psi = new ProcessStartInfo {
                    FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "shutdown.exe"),
                    Arguments = "/r /t 5 /d p:4:2 /c \"HyperWatch Setup: restart to finish installing Microsoft prerequisites\"",
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (var process = Process.Start(psi))
                {
                    if (!process.WaitForExit(30000) || process.ExitCode != 0)
                        throw new InvalidOperationException("Windows did not accept the restart request.");
                }
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Could not restart: " + ex.Message + Environment.NewLine + "Restart the server from the Start menu instead.",
                    "HyperWatch Setup", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        internal const string ResumeTaskName = "HyperWatch Setup Resume";

        private sealed class ResumeTaskBinding
        {
            internal readonly string PackagePath, LauncherPath, StatePath, RunId, UserSid;
            internal readonly string ManifestSha256, LauncherSha256, ModuleSha256, SetupSha256, TrustSha256;

            internal ResumeTaskBinding(string packagePath, string launcherPath, string statePath, string runId,
                string userSid, string manifestSha256, string launcherSha256, string moduleSha256,
                string setupSha256, string trustSha256)
            {
                PackagePath = packagePath;
                LauncherPath = launcherPath;
                StatePath = statePath;
                RunId = runId;
                UserSid = userSid;
                ManifestSha256 = manifestSha256;
                LauncherSha256 = launcherSha256;
                ModuleSha256 = moduleSha256;
                SetupSha256 = setupSha256;
                TrustSha256 = trustSha256;
            }
        }

        private static string FileSha256(string path)
        {
            using (var sha = SHA256.Create())
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", string.Empty).ToLowerInvariant();
        }

        private static HashSet<string> DelayedTaskTrustedSids()
        {
            var trusted = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value,
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
                // Windows modules and their ancestors are normally owned by TrustedInstaller.
                "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
            };
            using (var identity = WindowsIdentity.GetCurrent())
            {
                if (identity == null || identity.User == null ||
                    !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new InvalidOperationException("Protected resume task creation requires an elevated administrator token.");
                trusted.Add(identity.User.Value);
            }
            return trusted;
        }

        private static void AssertDelayedTaskPathCustody(string path)
        {
            string current = Path.GetFullPath(path);
            var trusted = DelayedTaskTrustedSids();
            bool leaf = true;
            while (!string.IsNullOrWhiteSpace(current))
            {
                bool directory = Directory.Exists(current);
                if (!directory && !File.Exists(current))
                    throw new FileNotFoundException("Protected resume task path is missing.", current);
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException("Protected resume task paths must not traverse reparse points or junctions.");

                FileSystemSecurity security = directory
                    ? (FileSystemSecurity)new DirectoryInfo(current).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                    : new FileInfo(current).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
                var owner = (SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier));
                if (owner == null || !trusted.Contains(owner.Value))
                    throw new InvalidOperationException("Protected resume task path has an untrusted owner: " + current);

                FileSystemRights danger = leaf
                    ? FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes |
                        FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.ChangePermissions |
                        FileSystemRights.TakeOwnership
                    : FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.Delete |
                        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
                AuthorizationRuleCollection rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
                foreach (FileSystemAccessRule rule in rules)
                {
                    if (rule.AccessControlType != AccessControlType.Allow ||
                        (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                    string sid = ((SecurityIdentifier)rule.IdentityReference).Value;
                    if (!trusted.Contains(sid) && (rule.FileSystemRights & danger) != 0)
                        throw new InvalidOperationException("Protected resume task path is replaceable by a lower-trust principal: " + current);
                }

                DirectoryInfo parent = Directory.GetParent(current);
                if (parent == null) break;
                current = parent.FullName;
                leaf = false;
            }
        }

        private static ResumeTaskBinding RetainVerifiedPackageForResume(string snapshot)
        {
            if (string.IsNullOrWhiteSpace(snapshot) || !Directory.Exists(snapshot))
                throw new DirectoryNotFoundException("The verified package snapshot is unavailable for protected resume.");
            AssertProtectedPackageDirectory(snapshot);

            string stateRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HyperWatch-Setup");
            AssertProtectedPackageDirectory(stateRoot);
            string statePath = Path.Combine(stateRoot, "setup-state.json");
            AssertDelayedTaskPathCustody(statePath);
            var stateInfo = new FileInfo(statePath);
            if (!stateInfo.Exists || stateInfo.Length < 2 || stateInfo.Length > 1024 * 1024)
                throw new InvalidOperationException("The protected prerequisite checkpoint has an invalid size.");

            Dictionary<string, object> state;
            using (var stream = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var reader = new StreamReader(stream, new UTF8Encoding(false, true)))
                state = new JavaScriptSerializer { MaxJsonLength = 1024 * 1024 }.DeserializeObject(reader.ReadToEnd()) as Dictionary<string, object>;
            Dictionary<string, object> prerequisites = Dict(state, "prerequisites");
            string runId = Text(state, "pendingRunId");
            string pendingAction = Text(state, "pendingAction");
            string manifestSha256 = Text(prerequisites, "restartPackageManifestSha256").ToLowerInvariant();
            if (state == null || Text(state, "packageVersion") != ProductVersion ||
                !new[] { "Install", "Modify" }.Contains(pendingAction) ||
                !Bool(prerequisites, "rebootRequired") ||
                !System.Text.RegularExpressions.Regex.IsMatch(runId, @"\A[0-9a-fA-F]{32}\z") ||
                !System.Text.RegularExpressions.Regex.IsMatch(manifestSha256, @"\A[0-9a-f]{64}\z"))
                throw new InvalidOperationException("The protected prerequisite checkpoint cannot authorize delayed Setup execution.");

            string manifestPath = Path.Combine(snapshot, "PACKAGE-MANIFEST.json");
            if (!FileSha256(manifestPath).Equals(manifestSha256, StringComparison.Ordinal))
                throw new InvalidOperationException("The verified package does not match the protected prerequisite checkpoint.");

            // Beside the Setup state, not in it: Uninstall and failed-install cleanup
            // refuse a state folder that holds anything they do not recognize.
            DeleteRetainedResumePackages();
            string target = Path.Combine(Path.GetDirectoryName(stateRoot), ResumePackagePrefix + runId.ToLowerInvariant());
            if (Directory.Exists(target) || File.Exists(target))
                throw new InvalidOperationException("A protected resume package already exists for this prerequisite checkpoint.");
            Directory.Move(snapshot, target);
            try
            {
                AssertProtectedPackageDirectory(target);
                string launcher = Path.Combine(target, "scripts", "HyperWatch.SetupResume.ps1");
                string module = Path.Combine(target, "scripts", "HyperWatch.ProtectedState.psm1");
                string setup = Path.Combine(target, "HyperWatch-Setup.exe");
                string trust = Path.Combine(target, "HyperWatch.PackageTrust.ps1");
                foreach (string file in new[] { launcher, module, setup, trust, Path.Combine(target, "PACKAGE-MANIFEST.json") })
                    AssertDelayedTaskPathCustody(file);
                using (var identity = WindowsIdentity.GetCurrent())
                    return new ResumeTaskBinding(target, launcher, statePath, runId, identity.User.Value,
                        manifestSha256, FileSha256(launcher), FileSha256(module), FileSha256(setup), FileSha256(trust));
            }
            catch
            {
                try { DeleteProtectedPackageSnapshot(target); } catch { }
                throw;
            }
        }

        // A one-time logon task for the signed-in administrator invokes only the
        // fixed Windows PowerShell host and the retained, protected resume launcher.
        private static void RegisterResumeAfterRestart(ResumeTaskBinding binding)
        {
            string command = WindowsPowerShellPath();
            AssertDelayedTaskPathCustody(command);
            AssertDelayedTaskPathCustody(binding.LauncherPath);
            string[] launch = {
                "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass",
                "-File", binding.LauncherPath,
                "-PackagePath", binding.PackagePath,
                "-SetupStatePath", binding.StatePath,
                "-RunId", binding.RunId,
                "-TaskUserSid", binding.UserSid,
                "-ExpectedManifestSha256", binding.ManifestSha256,
                "-ExpectedLauncherSha256", binding.LauncherSha256,
                "-ExpectedModuleSha256", binding.ModuleSha256,
                "-ExpectedSetupSha256", binding.SetupSha256,
                "-ExpectedTrustSha256", binding.TrustSha256,
                "-SigningMode", PackageSigningMode
            };
            string arguments = string.Join(" ", launch.Select(QuoteArgument).ToArray());
            // The working folder must not be the package: a folder in use cannot be deleted.
            Func<string,string> xml = value => System.Security.SecurityElement.Escape(value);
            string definition =
                "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" +
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" +
                "<RegistrationInfo><Description>Reopens HyperWatch Setup once from a protected, verified package after the restart it requested. The task removes itself when it runs.</Description></RegistrationInfo>" +
                "<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + xml(binding.UserSid) + "</UserId></LogonTrigger></Triggers>" +
                "<Principals><Principal id=\"Author\"><UserId>" + xml(binding.UserSid) + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>" +
                "<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" +
                "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>true</Enabled></Settings>" +
                "<Actions Context=\"Author\"><Exec><Command>" + xml(command) + "</Command><Arguments>" + xml(arguments) + "</Arguments><WorkingDirectory>" + xml(Environment.SystemDirectory) + "</WorkingDirectory></Exec></Actions>" +
                "</Task>";
            string file = Path.Combine(Path.GetTempPath(), "hyperwatch-setup-resume-" + Guid.NewGuid().ToString("N") + ".xml");
            try
            {
                File.WriteAllText(file, definition, Encoding.Unicode);
                int code = RunTaskScheduler("/Create /F /TN " + QuoteArgument(ResumeTaskName) + " /XML " + QuoteArgument(file));
                if (code != 0) throw new InvalidOperationException("Task Scheduler returned " + code + ".");
            }
            finally { try { File.Delete(file); } catch (Exception) { } }
        }

        internal static void RemoveResumeTask()
        {
            try
            {
                if (RunTaskScheduler("/Query /TN " + QuoteArgument(ResumeTaskName)) == 0)
                    RunTaskScheduler("/Delete /F /TN " + QuoteArgument(ResumeTaskName));
            }
            catch (Exception) { }
            try { DeleteRetainedResumePackages(); } catch (Exception) { }
        }

        private const string ResumePackagePrefix = "HyperWatch-Resume-";

        // A retained package is only needed until Setup opens again. Remove every
        // one, whatever happened to its checkpoint, so none stays behind.
        private static void DeleteRetainedResumePackages()
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string current = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            foreach (string retained in Directory.GetDirectories(programData, ResumePackagePrefix + "*"))
            {
                if (!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(retained), @"\AHyperWatch-Resume-[0-9a-f]{32}\z") ||
                    retained.Equals(current, StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    AssertProtectedPackageDirectory(retained);
                    AssertDelayedTaskPathCustody(retained);
                    DeleteProtectedPackageSnapshot(retained);
                }
                catch (Exception) { }
            }
        }

        private static int RunTaskScheduler(string arguments)
        {
            var psi = new ProcessStartInfo {
                FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "schtasks.exe"),
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var process = Process.Start(psi))
            {
                process.StandardOutput.ReadToEnd();
                process.StandardError.ReadToEnd();
                if (!process.WaitForExit(30000)) throw new InvalidOperationException("Task Scheduler did not respond.");
                return process.ExitCode;
            }
        }

        private void AppendDetail(string line)
        {
            if (detailsBox.TextLength > 200000) return;
            detailsBox.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + line + Environment.NewLine);
        }

        private void AppendProgressDetail(Dictionary<string, object> record)
        {
            string message = Text(record,"message");
            string line = ProgressStageName(Text(record,"stage"));
            if (!string.IsNullOrWhiteSpace(message)) line += ": " + message;
            string state = Text(record,"state");
            if (state == "failure") line += " (failed)";
            else if (state == "restart-required") line += " (restart required)";
            AppendDetail(line);
        }

        private string lastDownloadDetail = string.Empty;

        private void HideDownloadProgress()
        {
            downloadLabel.Visible = false;
            downloadBar.Visible = false;
            lastDownloadDetail = string.Empty;
        }

        // Display only. The status file is written by the elevated Setup helper and
        // is never used for any decision; a missing or odd file just hides the bar.
        private void ShowDownloadProgress(string path)
        {
            Dictionary<string, object> status = null;
            try
            {
                var info = new FileInfo(path);
                if (info.Exists && info.Length > 0 && info.Length <= 4096)
                {
                    string raw;
                    using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (var reader = new StreamReader(stream, new UTF8Encoding(false, true)))
                        raw = reader.ReadToEnd();
                    status = new JavaScriptSerializer { MaxJsonLength = 4096 }.DeserializeObject(raw) as Dictionary<string, object>;
                }
            }
            catch (Exception) { status = null; }
            string state = status == null ? string.Empty : Text(status,"state");
            if (status == null || !new[] {"downloading","retrying","verifying","verified","failed"}.Contains(state))
            {
                HideDownloadProgress();
                return;
            }
            long bytes = 0, total = 0;
            try { bytes = Convert.ToInt64(status["bytes"]); total = Convert.ToInt64(status["totalBytes"]); }
            catch (Exception) { HideDownloadProgress(); return; }
            if (total <= 0 || bytes < 0 || bytes > total) { HideDownloadProgress(); return; }
            string product = DownloadText(Text(status,"productName"));
            string file = DownloadText(Text(status,"fileName"));
            string host = DownloadText(Text(status,"sourceHost"));
            string amount = (bytes / 1048576.0).ToString("0.0") + " of " + (total / 1048576.0).ToString("0.0") + " MB";
            string text;
            if (state == "downloading") text = "Downloading " + product + " (" + file + ") from " + host + ": " + amount;
            else if (state == "retrying") text = "The connection to " + host + " failed. Retrying " + product + " (" + file + ") in a few seconds...";
            else if (state == "verifying") text = "Verifying " + product + " (" + file + ")";
            else if (state == "verified") text = "Downloaded and verified " + product + " (" + file + ")";
            else text = "Download failed: " + product + " (" + file + ") from " + host;
            downloadLabel.Text = text;
            downloadBar.Value = (int)Math.Min(1000L, bytes * 1000L / total);
            downloadLabel.Visible = true;
            downloadBar.Visible = true;
            string detail = state == "downloading" ? "Downloading " + product + " (" + file + ") from " + host + "." : text + ".";
            if (detail != lastDownloadDetail) { AppendDetail(detail); lastDownloadDetail = detail; }
        }

        private static string DownloadText(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return "file";
            var clean = new string(value.Where(c => !char.IsControl(c)).ToArray()).Trim();
            return clean.Length > 80 ? clean.Substring(0, 80) : clean;
        }

        private static Dictionary<string, object> ReadLatestProgress(
            string path, string runId, string action, string sourceCommit, ref int lastSequence, bool allowIncompleteTrailingRecord)
        {
            return ReadLatestProgress(path, runId, action, sourceCommit, ref lastSequence, allowIncompleteTrailingRecord, null);
        }

        private static Dictionary<string, object> ReadLatestProgress(
            string path, string runId, string action, string sourceCommit, ref int lastSequence, bool allowIncompleteTrailingRecord,
            List<Dictionary<string, object>> newRecords)
        {
            if (!File.Exists(path))
            {
                string archived = Path.Combine(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)),
                    "HyperWatch-Uninstall-Evidence", runId, "previous-setup", "progress", runId + ".jsonl");
                if (!File.Exists(archived)) return null;
                path = archived;
            }
            var info = new FileInfo(path);
            if (info.Length > 1024 * 1024)
                throw new InvalidOperationException("Setup progress channel exceeded the 1 MB safety limit.");

            string raw;
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var reader = new StreamReader(stream, new UTF8Encoding(false, true)))
                raw = reader.ReadToEnd();

            string normalized = raw.Replace("\r\n","\n").Replace('\r','\n');
            bool trailingRecordComplete = normalized.Length == 0 || normalized.EndsWith("\n",StringComparison.Ordinal);
            if (!trailingRecordComplete && !allowIncompleteTrailingRecord)
                throw new InvalidOperationException("Setup progress channel ended with an incomplete record.");

            string[] allLines = normalized.Split(new[] {'\n'}, StringSplitOptions.None);
            int lineCount = trailingRecordComplete ? allLines.Length : allLines.Length - 1;

            var serializer = new JavaScriptSerializer { MaxJsonLength = 1024 * 1024 };
            Dictionary<string, object> latest = null;
            int previous = 0;
            for (int i = 0; i < lineCount; i++)
            {
                string line = allLines[i];
                if (string.IsNullOrWhiteSpace(line)) continue;
                if (line.Length > 4096) throw new InvalidOperationException("Setup progress record is oversized.");
                Dictionary<string, object> record;
                try { record = serializer.DeserializeObject(line) as Dictionary<string, object>; }
                catch (Exception ex) { throw new InvalidOperationException("Setup progress record is malformed.", ex); }
                if (record == null) throw new InvalidOperationException("Setup progress record is invalid.");
                if (!Text(record,"runId").Equals(runId,StringComparison.OrdinalIgnoreCase) ||
                    !Text(record,"action").Equals(action,StringComparison.OrdinalIgnoreCase) ||
                    !Text(record,"packageVersion").Equals(ProductVersion,StringComparison.Ordinal) ||
                    !Text(record,"sourceCommit").Equals(sourceCommit,StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Setup progress record does not belong to this exact Setup run.");

                int sequence;
                try { sequence = Convert.ToInt32(record["sequence"]); }
                catch { throw new InvalidOperationException("Setup progress sequence is invalid."); }
                if (sequence <= previous) throw new InvalidOperationException("Setup progress records are out of order.");
                previous = sequence;
                latest = record;
                if (newRecords != null && sequence > lastSequence) newRecords.Add(record);
            }
            if (previous < lastSequence) throw new InvalidOperationException("Setup progress sequence moved backwards.");
            lastSequence = previous;
            return latest;
        }

        private static async Task<string> ReadBoundedProcessOutputAsync(StreamReader reader, int maxChars)
        {
            if (reader == null) return string.Empty;
            if (maxChars < 1024) throw new ArgumentOutOfRangeException("maxChars");

            var kept = new StringBuilder(Math.Min(maxChars, 32768));
            var buffer = new char[4096];
            bool truncated = false;
            while (true)
            {
                int count = await reader.ReadAsync(buffer, 0, buffer.Length);
                if (count <= 0) break;

                int remaining = maxChars - kept.Length;
                if (remaining > 0)
                    kept.Append(buffer, 0, Math.Min(remaining, count));
                if (count > remaining) truncated = true;
            }
            if (truncated) kept.Append(Environment.NewLine + "[Additional process output was truncated by HyperWatch Setup.]");
            return kept.ToString();
        }

        private static async Task<Tuple<int,string>> RunPowerShellAsync(List<string> args, string workingDirectory)
        {
            return await Task.Run(delegate
            {
                var psi = new ProcessStartInfo {
                    FileName = WindowsPowerShellPath(),
                    Arguments = string.Join(" ", args.Select(QuoteArgument).ToArray()),
                    WorkingDirectory = workingDirectory,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                using (var process = Process.Start(psi))
                {
                    if (process == null) throw new InvalidOperationException("HyperWatch Setup process could not be created.");
                    // Drain both redirected streams concurrently so a full pipe cannot deadlock Setup,
                    // but retain only bounded support detail in the GUI.
                    Task<string> stdout = ReadBoundedProcessOutputAsync(process.StandardOutput, 256 * 1024);
                    Task<string> stderr = ReadBoundedProcessOutputAsync(process.StandardError, 128 * 1024);
                    process.WaitForExit();
                    Task.WaitAll(stdout, stderr);
                    string detail = stdout.Result + (string.IsNullOrWhiteSpace(stderr.Result) ? string.Empty : Environment.NewLine + stderr.Result);
                    return Tuple.Create(process.ExitCode, detail);
                }
            });
        }

        private static async Task<Tuple<int,string>> RunAssessmentPowerShellAsync(List<string> args, string workingDirectory)
        {
            return await Task.Run(delegate
            {
                string arguments = string.Join(" ", args.Select(QuoteArgument).ToArray());
                // The read-only assessment belongs to this wizard. Let Windows end its
                // process tree even when the wizard exits before its cleanup can run.
                using (var process = OwnedProcess.StartPipes(WindowsPowerShellPath(), arguments, workingDirectory))
                using (var stdoutReader = new StreamReader(process.StandardOutput, Console.OutputEncoding))
                using (var stderrReader = new StreamReader(process.StandardError, Console.OutputEncoding))
                {
                    process.StandardInput.Dispose();
                    Task<string> stdout = ReadBoundedProcessOutputAsync(stdoutReader, 256 * 1024);
                    Task<string> stderr = ReadBoundedProcessOutputAsync(stderrReader, 128 * 1024);
                    if (!process.WaitForExit(int.MaxValue))
                        throw new InvalidOperationException("Setup assessment process exit was not confirmed.");
                    int exitCode = process.ExitCode;
                    if (!process.Cleanup(1000))
                        throw new InvalidOperationException("Setup assessment process cleanup was not confirmed.");
                    Task.WaitAll(stdout, stderr);
                    string detail = stdout.Result + (string.IsNullOrWhiteSpace(stderr.Result) ? string.Empty : Environment.NewLine + stderr.Result);
                    return Tuple.Create(exitCode, detail);
                }
            });
        }

        private async Task<Dictionary<string, object>> RunAssessmentProcessAsync(bool actionOnly)
        {
            int requestGeneration = assessmentGeneration, requestRevision = planRevision;
            string snapshot = null;
            Dictionary<string, object> root = null;
            // Capture operator intent before the first await. Later edits cannot
            // change this request or make its response current again.
                var args = new List<string> {
                    "-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass",
                    "-File",string.Empty,
                    "-SourcePath",string.Empty,
                    "-InstallPath",installPath.Text,
                    "-DataPath",dataPath.Text,
                    "-SiteName",siteName.Text,
                    "-HostName",hostName.Text,
                    "-CertificateThumbprint",CertificateThumbprintForCurrentPlan(),
                    "-IisAppPoolName",appPoolName.Text,
                    "-IisSitePath",sitePath.Text,
                    "-ExpectedVersion",ProductVersion
                };
                if (!actionOnly && allowUntrustedSelfSigned.Checked &&
                    (SelectedAction() == "Resume" ? pendingAction : SelectedAction()) == "Install")
                    args.Add("-AllowUntrustedSelfSignedCertificate");
                if (actionOnly)
                {
                    args.Add("-ActionStateOnly");
                }
                else
                {
                    args.Add("-Action");
                    args.Add(SelectedAction() == "Resume" ? pendingAction : SelectedAction());
                    args.Add("-MonitoringProfile");
                    args.Add(Convert.ToString(profile.SelectedItem));
                    args.Add("-GatewayMode"); args.Add(GatewayModeForCurrentPlan());
                    if (GatewayModeForCurrentPlan() == "External")
                    {
                        args.Add("-ExternalGatewayUrl"); args.Add(ExternalGatewayEndpointForCurrentPlan());
                    }
                }

            try
            {
                snapshot = await Task.Run(delegate { return CreateVerifiedPackageSnapshot(SourceRoot()); });
                args[args.IndexOf("-File") + 1] = Path.Combine(snapshot, "scripts", "Test-HyperWatchSetupPrerequisites.ps1");
                args[args.IndexOf("-SourcePath") + 1] = snapshot;
                var gatewayProof = !actionOnly && args[args.IndexOf("-GatewayMode") + 1] == "LocalManagedWsl"
                    ? BindSnapshotGatewayAssessment(args, snapshot, requestGeneration, requestRevision)
                    : null;
                Tuple<int,string> result = await RunAssessmentPowerShellAsync(args, snapshot);
                if (result.Item1 != 0) throw new InvalidOperationException(LastNonEmptyLine(result.Item2));
                string json = LastJsonLine(result.Item2);
                var serializer = new JavaScriptSerializer { MaxJsonLength = 1024 * 1024 };
                root = serializer.DeserializeObject(json) as Dictionary<string, object>;
                if (root == null) throw new InvalidOperationException("Setup assessment returned an invalid result.");
                if (gatewayProof != null)
                    gatewayAssessmentProofs.Add(Dict(root, "assessment"), gatewayProof);
            }
            catch
            {
                if (snapshot != null)
                    DeleteProtectedPackageSnapshot(snapshot);
                throw;
            }

            if (snapshot != null)
                await Task.Run(delegate { DeleteProtectedPackageSnapshot(snapshot); });
            return root;
        }
        private static PackageGatewayProof BindSnapshotGatewayAssessment(List<string> args, string verifiedSnapshot, int generation, int revision)
        {
            // The caller has verified the protected snapshot's complete payload.
            // Bind the GUI's proof to the build-pinned manifest, independently of
            // the unpinned package metadata and the child assessment's output.
            args.Add("-SnapshotGatewayBundleSha256");
            args.Add(PackageGatewayBundleSha256);
            if (PackageGatewayBundleSha256 == "none") return null;

            var serializer = new JavaScriptSerializer { MaxJsonLength = 65536 };
            var bundle = serializer.DeserializeObject(ReadBoundGatewayBundleManifest(verifiedSnapshot, PackageGatewayBundleSha256)) as Dictionary<string, object>;
            string commit = Text(bundle, "sourceCommit"), tree = Text(bundle, "sourceTree");
            if (!System.Text.RegularExpressions.Regex.IsMatch(commit, @"\A[0-9a-f]{40}\z") || !System.Text.RegularExpressions.Regex.IsMatch(tree, @"\A[0-9a-f]{40}\z"))
                throw new InvalidOperationException("Gateway package identity is invalid.");
            string publicationHost = args[args.IndexOf("-HostName") + 1];
            return new PackageGatewayProof(commit, tree, PackageGatewayBundleSha256, "https://" + publicationHost.ToLowerInvariant(), generation, revision);
        }

        private string CertificateThumbprintForCurrentPlan()
        {
            if (SelectedAction() == "Resume") return pendingCertificateThumbprint;
            var selected = certificate.SelectedItem as CertificateItem;
            if (selected != null) return selected.Thumbprint;
            string actionName = SelectedAction() == "Resume" ? pendingAction : SelectedAction();
            if ((actionName == "Repair" || actionName == "Uninstall") && !string.IsNullOrWhiteSpace(recordedCertificateThumbprint))
                return recordedCertificateThumbprint;
            return string.Empty;
        }

        private string GatewayModeForCurrentPlan()
        {
            string selected = SelectedAction();
            if (selected == "Resume") return pendingGatewayMode;
            if (selected == "Repair" || selected == "Uninstall") return "Preserve";
            switch (gatewayMode.SelectedIndex)
            {
                case 0: return "Preserve";
                case 1: return "CoreOnly";
                case 2: return "External";
                case 3: return "LocalManagedWsl";
                default: throw new InvalidOperationException("Select a browser RDP gateway mode.");
            }
        }

        private string ExternalGatewayEndpointForCurrentPlan()
        {
            return CanonicalExternalGatewayEndpoint(SelectedAction() == "Resume" ? pendingExternalGatewayUrl : externalGatewayUrl.Text);
        }

        private static string CanonicalExternalGatewayEndpoint(string value)
        {
            Uri endpoint;
            if (value.Length == 0 || value.Length > 2048 || value.Any(c => c <= 32 || c == 127) ||
                value.IndexOfAny(new[] { '\\', '?', '#' }) >= 0 ||
                System.Text.RegularExpressions.Regex.IsMatch(value, "%(?:0[0-9a-f]|1[0-9a-f]|7f)", System.Text.RegularExpressions.RegexOptions.IgnoreCase) ||
                !Uri.TryCreate(value, UriKind.Absolute, out endpoint) || endpoint.Scheme != "https" ||
                string.IsNullOrEmpty(endpoint.Host) || endpoint.UserInfo.Length > 0 || endpoint.Query.Length > 0 || endpoint.Fragment.Length > 0)
                throw new InvalidOperationException("Enter an HTTPS gateway endpoint without credentials, query, fragment or control characters.");
            var builder = new UriBuilder(endpoint); builder.Host = endpoint.IdnHost.ToLowerInvariant();
            return System.Text.RegularExpressions.Regex.Replace(builder.Uri.AbsoluteUri, "/$", string.Empty);
        }

        private static void VerifyCertificatePackageSelection(string snapshot, string mode, string bundleDigest)
        {
            if (mode != "LocalManagedWsl") return;
            ReadBoundGatewayBundleManifest(snapshot, bundleDigest);
        }

        private static string ReadBoundGatewayBundleManifest(string snapshot, string bundleDigest)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(bundleDigest, @"\A[0-9a-f]{64}\z"))
                throw new InvalidOperationException("Local Managed requires a verified Managed Windows package. Select the Managed package or choose Core only.");

            string manifest = Path.Combine(snapshot, "gateway-bundle", "MANAGED-GATEWAY-BUNDLE.json");
            using (var input = new FileStream(manifest, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var sha = SHA256.Create())
            {
                if (input.Length < 1 || input.Length > 65536)
                    throw new InvalidOperationException("The Managed gateway bundle manifest is outside its size limit.");
                var bytes = new byte[(int)input.Length];
                int offset = 0;
                while (offset < bytes.Length)
                {
                    int read = input.Read(bytes, offset, bytes.Length - offset);
                    if (read == 0) throw new EndOfStreamException("The Managed gateway bundle manifest was truncated.");
                    offset += read;
                }
                if (input.ReadByte() != -1 ||
                    BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", string.Empty).ToLowerInvariant() != bundleDigest)
                    throw new InvalidOperationException("The Managed gateway bundle does not match this Setup package. Extract a fresh verified package and try again.");
                return new UTF8Encoding(false, true).GetString(bytes);
            }
        }

        private string SelectedAction()
        {
            string value = Convert.ToString(action.SelectedItem) ?? string.Empty;
            return value == FailedInstallCleanupLabel ? "Uninstall" : value;
        }

        private string DisplayAction()
        {
            if (failedInstallCleanup && SelectedAction() == "Uninstall") return FailedInstallCleanupLabel;
            return SelectedAction() == "Resume" ? "Resume " + pendingAction : SelectedAction();
        }

        private static Dictionary<string, object> Dict(Dictionary<string, object> parent, string key)
        {
            object value;
            if (parent != null && parent.TryGetValue(key, out value))
            {
                var dict = value as Dictionary<string, object>;
                if (dict != null) return dict;
            }
            return new Dictionary<string, object>();
        }

        private static object[] ArrayValue(Dictionary<string, object> parent, string key)
        {
            object value;
            if (parent != null && parent.TryGetValue(key, out value))
            {
                var values = value as object[];
                if (values != null) return values;
                var list = value as System.Collections.ArrayList;
                if (list != null) return list.ToArray();
            }
            return new object[0];
        }

        private static string Text(Dictionary<string, object> parent, string key)
        {
            object value;
            return parent != null && parent.TryGetValue(key, out value) && value != null ? Convert.ToString(value) : string.Empty;
        }

        private static bool Bool(Dictionary<string, object> parent, string key)
        {
            object value;
            return parent != null && parent.TryGetValue(key, out value) && value != null && Convert.ToBoolean(value);
        }

        private async Task CreateLocalCertificateAsync()
        {
            if (busy || SelectedAction() != "Install") return;
            string requestedHost = hostName.Text.Trim();
            if (requestedHost.Length == 0 || requestedHost.Length > 253 || requestedHost.EndsWith(".") ||
                requestedHost.Split('.').Any(part => part.Length == 0 || part.Length > 63 ||
                    !System.Text.RegularExpressions.Regex.IsMatch(part, @"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")))
            {
                MessageBox.Show(this, "Enter a valid HTTPS hostname before creating a local certificate.", "HyperWatch Setup", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            busy = true;
            UpdateNavigation();
            string snapshot = null;
            string operation = "verify the Setup package";
            // Package verification and key generation take a while; show that
            // Setup is working and for how long.
            var certificateClock = Stopwatch.StartNew();
            var certificateTimer = new Timer { Interval = 1000 };
            Action showCertificateProgress = delegate {
                string step = operation == "create the local certificate" ? "Creating the certificate" : "Checking the Setup package";
                certificateProgress.Text = step + "... " + (int)certificateClock.Elapsed.TotalMinutes + ":" + certificateClock.Elapsed.Seconds.ToString("00") + " elapsed";
            };
            certificateTimer.Tick += delegate { showCertificateProgress(); };
            showCertificateProgress();
            certificateProgress.Visible = true;
            certificateTimer.Start();
            try
            {
                int revision = planRevision;
                string mode = GatewayModeForCurrentPlan();
                if (mode == "External") ExternalGatewayEndpointForCurrentPlan();
                snapshot = await Task.Run(delegate { return CreateVerifiedPackageSnapshot(SourceRoot()); });
                VerifyCertificatePackageSelection(snapshot, mode, PackageGatewayBundleSha256);
                if (revision != planRevision || SelectedAction() != "Install")
                    throw new InvalidOperationException("The setup plan changed. Review Web Access and try again.");
                if (MessageBox.Show(this,
                    "Create a one-year, non-exportable self-signed HTTPS certificate for " + requestedHost + " in LocalMachine/My?" + Environment.NewLine + Environment.NewLine +
                    "This creates a local certificate but does not install a trusted root or make other computers trust it. Setup records ownership and removes unused generated certificates during Uninstall or failed-install rollback. If Setup is cancelled before installation, the certificate remains recorded for a later uninstall. Use an organization-trusted certificate for production.",
                    "Create new local cert", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK) return;
                operation = "create the local certificate";
                var args = new List<string> {
                    "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", Path.Combine(snapshot,"scripts","New-HyperWatchLocalCertificate.ps1"),
                    "-HostName", requestedHost
                };
                var result = await RunPowerShellAsync(args, snapshot);
                if (result.Item1 != 0)
                    throw new InvalidOperationException(HelperFailureDetail(result.Item2, "Certificate helper exited with code " + result.Item1 + "."));
                var serializer = new JavaScriptSerializer { MaxJsonLength = 1024 * 1024 };
                var created = serializer.DeserializeObject(LastJsonLine(result.Item2)) as Dictionary<string, object>;
                string thumb = Text(created, "thumbprint");
                if (!Bool(created, "ok") || thumb.Length != 40 || thumb.Any(ch => !Uri.IsHexDigit(ch)))
                    throw new InvalidOperationException("The local certificate creation response was not valid.");
                LoadCertificates();
                var selected = certificate.Items.Cast<object>().OfType<CertificateItem>()
                    .FirstOrDefault(item => item.Thumbprint.Equals(thumb,StringComparison.OrdinalIgnoreCase));
                if (selected == null) throw new InvalidOperationException("The certificate was created but not found in LocalMachine/My. Inspect the certificate store before retrying.");
                certificate.SelectedItem = selected;
                allowUntrustedSelfSigned.Checked = true;
                assessmentReady = false;
                MessageBox.Show(this,
                    "Local certificate created for " + requestedHost + "." + Environment.NewLine +
                    "Thumbprint: " + thumb + Environment.NewLine + Environment.NewLine +
                    "Clients must explicitly trust this exact certificate before HTTPS access. System Check will still enforce validity, DNS matching and the other prerequisites.",
                    "Local certificate created", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this,"Could not " + operation + ": " + ex.Message,
                    "HyperWatch Setup",MessageBoxButtons.OK,MessageBoxIcon.Error);
            }
            finally
            {
                if (snapshot != null)
                {
                    try { DeleteProtectedPackageSnapshot(snapshot); }
                    catch (Exception ex) { MessageBox.Show(this, "Package staging cleanup: " + ex.Message, "HyperWatch Setup", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
                }
                certificateTimer.Stop();
                certificateTimer.Dispose();
                certificateProgress.Visible = false;
                busy = false;
                UpdateNavigation();
            }
        }

        private void LoadCertificates()
        {
            certificate.Items.Clear();
            try
            {
                using (var store = new X509Store(StoreName.My, StoreLocation.LocalMachine))
                {
                    store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                    foreach (var cert in store.Certificates.Cast<X509Certificate2>()
                        .Where(c => c.HasPrivateKey)
                        .OrderByDescending(c => c.NotAfter))
                        certificate.Items.Add(new CertificateItem(cert));
                }
            }
            catch {}
            if (certificate.Items.Count > 0) certificate.SelectedIndex = 0;
        }

        private void OpenLog()
        {
            if (string.IsNullOrWhiteSpace(lastLogPath) || !File.Exists(lastLogPath)) return;
            try { Process.Start("notepad.exe", QuoteArgument(lastLogPath)); }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "HyperWatch Setup", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        }

        private static string FindLastLogPath(string output)
        {
            if (string.IsNullOrWhiteSpace(output)) return string.Empty;
            foreach (string line in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Reverse())
            {
                int index = line.IndexOf("Log=", StringComparison.OrdinalIgnoreCase);
                if (index >= 0) return line.Substring(index + 4).Trim();
            }
            return string.Empty;
        }

        private static string LastJsonLine(string output)
        {
            foreach (string line in (output ?? string.Empty).Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Reverse())
            {
                string value = line.Trim();
                if (value.StartsWith("{") && value.EndsWith("}")) return value;
            }
            throw new InvalidOperationException("Setup assessment did not return machine-readable JSON.");
        }

        // HW-45: prefer the helper's own one-line JSON reason over a wrapped error record fragment.
        private static string HelperFailureDetail(string output, string fallbackPrefix)
        {
            foreach (string line in (output ?? string.Empty).Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Reverse())
            {
                string value = line.Trim();
                if (!value.StartsWith("{") || !value.EndsWith("}")) continue;
                try
                {
                    var parsed = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 }.DeserializeObject(value) as Dictionary<string, object>;
                    string reason = parsed == null ? string.Empty : Text(parsed, "error");
                    if (reason.Length > 0) return reason;
                }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
            }
            return fallbackPrefix + " " + LastNonEmptyLine(output);
        }

        private static string LastNonEmptyLine(string output)
        {
            string detail = (output ?? string.Empty).Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line.Trim()).LastOrDefault(line => line.Length > 0);
            return detail ?? "PowerShell operation failed without returning diagnostic output.";
        }

        private static string CurrentWindowsPrincipal()
        {
            using (var identity = WindowsIdentity.GetCurrent())
                return identity == null ? string.Empty : identity.Name;
        }

        private string SourceRoot()
        {
            return AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        }

        private void SetupForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            if (busy)
            {
                e.Cancel = true;
                MessageBox.Show(this,
                    "Setup is busy. Wait for the current check or setup operation to finish before closing.",
                    "HyperWatch Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private static ComboBox Combo()
        {
            return new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Height = 30 };
        }

        private static TextBox Box(string value)
        {
            return new TextBox { Text = value, Height = 28 };
        }

        private static RichTextBox ReadOnlyText()
        {
            return new RichTextBox {
                ReadOnly = true,
                BorderStyle = BorderStyle.FixedSingle,
                DetectUrls = false,
                Font = new Font("Segoe UI", 9F)
            };
        }

        private Label Note(string text)
        {
            return new Label {
                Name = "PageNote",
                Text = text,
                ForeColor = TextMuted,
                AutoSize = false,
                Width = 650,
                Height = 68
            };
        }

        private Label FieldLabel(string text)
        {
            return new Label {
                Text = text,
                Font = new Font("Segoe UI Semibold", 9F),
                ForeColor = TextPrimary,
                AutoSize = true
            };
        }

        private void AddLabeled(Control parent, string labelText, Control control, int y)
        {
            Label label = FieldLabel(labelText);
            label.Location = new Point(0, y);
            control.Location = new Point(0, y + 24);
            control.Width = 620;
            control.AccessibleName = labelText;
            parent.Controls.Add(label);
            parent.Controls.Add(control);
        }

        private static Button SecondaryButton(string text)
        {
            var b = new Button { Text = text, Width = 110, Height = 32, FlatStyle = FlatStyle.Flat, BackColor = Color.White };
            b.FlatAppearance.BorderColor = Color.FromArgb(190, 198, 209);
            return b;
        }

        private void StyleSecondary(Button button)
        {
            button.FlatStyle = FlatStyle.Flat;
            button.BackColor = Color.White;
            button.ForeColor = TextPrimary;
            button.FlatAppearance.BorderColor = Color.FromArgb(190, 198, 209);
        }

        private void StylePrimary(Button button)
        {
            button.FlatStyle = FlatStyle.Flat;
            button.BackColor = Accent;
            button.ForeColor = Color.White;
            button.FlatAppearance.BorderColor = Accent;
        }

        private static string WindowsPowerShellPath()
        {
            string system = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string value = Path.Combine(system, "WindowsPowerShell", "v1.0", "powershell.exe");
            if (!File.Exists(value)) throw new FileNotFoundException("Windows PowerShell was not found in System32.", value);
            return value;
        }

        private static DirectorySecurity ProtectedPackageDirectorySecurity()
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            var inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                inheritance,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                inheritance,
                PropagationFlags.None,
                AccessControlType.Allow));
            return security;
        }

        private static void AssertProtectedPackageDirectory(string path)
        {
            var directory = new DirectoryInfo(path);
            if (!directory.Exists) throw new DirectoryNotFoundException("Protected package staging directory is missing: " + path);
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Protected package staging directory must not be a reparse point or junction.");

            DirectorySecurity security = directory.GetAccessControl(AccessControlSections.Access);
            if (!security.AreAccessRulesProtected)
                throw new InvalidOperationException("Protected package staging directory still inherits permissions.");

            string systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value;
            string administratorsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value;
            bool systemFull = false;
            bool administratorsFull = false;
            AuthorizationRuleCollection rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
            foreach (FileSystemAccessRule rule in rules)
            {
                string sid = ((SecurityIdentifier)rule.IdentityReference).Value;
                if (rule.AccessControlType != AccessControlType.Allow ||
                    (sid != systemSid && sid != administratorsSid))
                    throw new InvalidOperationException("Protected package staging directory grants access outside SYSTEM and Administrators.");

                bool full = (rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl;
                bool inheritedToChildren =
                    (rule.InheritanceFlags & InheritanceFlags.ContainerInherit) != 0 &&
                    (rule.InheritanceFlags & InheritanceFlags.ObjectInherit) != 0;
                if (!full || !inheritedToChildren)
                    throw new InvalidOperationException("Protected package staging directory ACL is incomplete.");

                if (sid == systemSid) systemFull = true;
                if (sid == administratorsSid) administratorsFull = true;
            }

            if (!systemFull || !administratorsFull)
                throw new InvalidOperationException("Protected package staging directory is missing required SYSTEM/Administrators access.");
        }

        private static bool IsPathWithin(string candidate, string root)
        {
            string fullCandidate = Path.GetFullPath(candidate).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            return fullCandidate.Equals(fullRoot, StringComparison.OrdinalIgnoreCase) ||
                fullCandidate.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }

        private sealed class PackageFileExpectation
        {
            internal readonly string RelativePath;
            internal readonly long ExactBytes;
            internal readonly long MaximumBytes;

            internal PackageFileExpectation(string relativePath, long exactBytes, long maximumBytes)
            {
                RelativePath = relativePath;
                ExactBytes = exactBytes;
                MaximumBytes = maximumBytes;
            }
        }

        private sealed class PackageSourceInventory
        {
            internal readonly string Root;
            internal readonly Dictionary<string, PackageFileExpectation> Files;
            internal readonly long MaximumStagingBytes;

            internal PackageSourceInventory(string root, Dictionary<string, PackageFileExpectation> files, long maximumStagingBytes)
            {
                Root = root;
                Files = files;
                MaximumStagingBytes = maximumStagingBytes;
            }
        }

        private static string PackageSourcePath(string root, string relativePath)
        {
            if (string.IsNullOrWhiteSpace(relativePath) || relativePath.IndexOf('\\') >= 0 ||
                relativePath.StartsWith("/", StringComparison.Ordinal) || relativePath.EndsWith("/", StringComparison.Ordinal))
                throw new InvalidOperationException("Setup bootstrapper contains an invalid package inventory path.");

            string[] segments = relativePath.Split('/');
            foreach (string segment in segments)
            {
                if (segment.Length == 0 || segment == "." || segment == ".." || segment.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                    throw new InvalidOperationException("Setup bootstrapper contains an invalid package inventory path.");
            }

            string result = Path.GetFullPath(Path.Combine(root, relativePath.Replace('/', Path.DirectorySeparatorChar)));
            if (!IsPathWithin(result, root) || result.Equals(Path.GetFullPath(root), StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Setup bootstrapper package inventory escapes the package source.");
            return result;
        }

        private static Dictionary<string, PackageFileExpectation> ExpectedPackageFiles()
        {
            if (PackageFileInventoryBase64.Contains("_") || PackageFileInventoryBase64.Length == 0)
                throw new InvalidOperationException("Setup bootstrapper was not bound to a package file inventory at build time.");

            string inventory;
            try
            {
                inventory = new UTF8Encoding(false, true).GetString(Convert.FromBase64String(PackageFileInventoryBase64));
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("Setup bootstrapper package inventory is invalid.", ex);
            }

            var files = new Dictionary<string, PackageFileExpectation>(StringComparer.OrdinalIgnoreCase);
            foreach (string rawLine in inventory.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string line = rawLine.TrimEnd('\r');
                int separator = line.IndexOf('\t');
                long exactBytes;
                if (separator <= 0 || separator != line.LastIndexOf('\t') ||
                    !long.TryParse(line.Substring(separator + 1), out exactBytes) ||
                    exactBytes < 0 || exactBytes > PackageMaximumFileBytes)
                    throw new InvalidOperationException("Setup bootstrapper package inventory contains invalid size metadata.");

                string relativePath = line.Substring(0, separator);
                PackageSourcePath(Path.GetPathRoot(Environment.SystemDirectory), relativePath);
                if (files.Count >= PackageMaximumFiles - 2 || files.ContainsKey(relativePath))
                    throw new InvalidOperationException("Setup bootstrapper package inventory contains too many or duplicate files.");
                files.Add(relativePath, new PackageFileExpectation(relativePath, exactBytes, exactBytes));
            }

            if (!files.ContainsKey("HyperWatch.PackageTrust.ps1"))
                throw new InvalidOperationException("Setup bootstrapper package inventory does not contain its trust allowlist.");

            files.Add("PACKAGE-MANIFEST.json", new PackageFileExpectation(
                "PACKAGE-MANIFEST.json", -1L, PackageManifestMaximumBytes));
            files.Add("HyperWatch-Setup.exe", new PackageFileExpectation(
                "HyperWatch-Setup.exe", -1L, PackageSetupMaximumBytes));
            return files;
        }

        private static HashSet<string> ExpectedPackageDirectories(IEnumerable<string> filePaths)
        {
            var directories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string filePath in filePaths)
            {
                int separator = filePath.LastIndexOf('/');
                while (separator > 0)
                {
                    string directory = filePath.Substring(0, separator);
                    directories.Add(directory);
                    separator = directory.LastIndexOf('/');
                }
            }
            return directories;
        }

        // The package folder may be writable by other users (for example a
        // folder under C:\ inherits Authenticated Users Modify). That cannot
        // fill the system volume: only build-bound names are admitted, each at
        // its exact length, and the copy stops if a file grows. Content changes
        // fail the hash check of the protected snapshot.
        private static PackageSourceInventory InspectPackageSource(string source)
        {
            var root = new DirectoryInfo(source);
            if (!root.Exists) throw new DirectoryNotFoundException("HyperWatch package source directory is missing: " + source);
            if ((root.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("HyperWatch package source root must not be a reparse point or junction.");

            string rootPath = root.FullName.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            Dictionary<string, PackageFileExpectation> expectedFiles = ExpectedPackageFiles();
            HashSet<string> expectedDirectories = ExpectedPackageDirectories(expectedFiles.Keys);
            var foundFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var foundDirectories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            int observedEntries = 0;
            var pending = new Stack<Tuple<string, string>>();
            pending.Push(Tuple.Create(rootPath, string.Empty));
            while (pending.Count > 0)
            {
                var current = pending.Pop();
                foreach (string entry in Directory.EnumerateFileSystemEntries(current.Item1))
                {
                    if (++observedEntries > expectedFiles.Count + expectedDirectories.Count)
                        throw new InvalidOperationException("HyperWatch package source contains more entries than its build-bound inventory.");

                    FileAttributes attributes = File.GetAttributes(entry);
                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                        throw new InvalidOperationException("HyperWatch package contains a reparse point or junction: " + entry);

                    string name = Path.GetFileName(entry);
                    string relative = current.Item2.Length == 0 ? name : current.Item2 + "/" + name;
                    if ((attributes & FileAttributes.Directory) != 0)
                    {
                        if (!expectedDirectories.Contains(relative) || !foundDirectories.Add(relative))
                            throw new InvalidOperationException("HyperWatch package contains an unexpected directory: " + relative);
                        pending.Push(Tuple.Create(entry, relative));
                    }
                    else
                    {
                        PackageFileExpectation expected;
                        if (!expectedFiles.TryGetValue(relative, out expected) || !foundFiles.Add(relative))
                            throw new InvalidOperationException("HyperWatch package contains an unexpected file: " + relative);
                        long length = new FileInfo(entry).Length;
                        if ((expected.ExactBytes >= 0 && length != expected.ExactBytes) || length > expected.MaximumBytes)
                            throw new InvalidOperationException("HyperWatch package file size differs from its build-bound limit: " + relative);
                    }
                }
            }

            if (foundFiles.Count != expectedFiles.Count || foundDirectories.Count != expectedDirectories.Count)
                throw new InvalidOperationException("HyperWatch package source is missing a build-bound file or directory.");

            long maximumStagingBytes = 0L;
            try
            {
                checked
                {
                    foreach (PackageFileExpectation expected in expectedFiles.Values)
                        maximumStagingBytes += expected.MaximumBytes;
                }
            }
            catch (OverflowException ex)
            {
                throw new InvalidOperationException("HyperWatch package staging size metadata overflowed.", ex);
            }
            if (maximumStagingBytes > PackageMaximumStagingBytes)
                throw new InvalidOperationException("HyperWatch package exceeds the maximum staging size.");

            return new PackageSourceInventory(rootPath, expectedFiles, maximumStagingBytes);
        }

        private static void AssertPackageStagingCapacity(string programData, long maximumStagingBytes)
        {
            var drive = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(programData)));
            long required;
            try { required = checked(maximumStagingBytes + PackageStagingReserveBytes); }
            catch (OverflowException ex) { throw new InvalidOperationException("HyperWatch package free-space requirement overflowed.", ex); }
            if (!drive.IsReady || drive.AvailableFreeSpace < required)
                throw new IOException("Windows ProgramData does not have enough free space to stage HyperWatch while preserving the system reserve.");
        }

        private static void CopyPackageFileBounded(string source, string destination, PackageFileExpectation expected)
        {
            FileAttributes attributes = File.GetAttributes(source);
            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                throw new InvalidOperationException("HyperWatch package file is no longer a regular file: " + expected.RelativePath);

            using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan))
            {
                long sourceBytes = input.Length;
                if ((expected.ExactBytes >= 0 && sourceBytes != expected.ExactBytes) || sourceBytes > expected.MaximumBytes)
                    throw new InvalidOperationException("HyperWatch package file changed size before staging: " + expected.RelativePath);

                string parent = Path.GetDirectoryName(destination);
                if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                using (var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.SequentialScan))
                {
                    var buffer = new byte[65536];
                    long copied = 0L;
                    while (copied < sourceBytes)
                    {
                        int wanted = (int)Math.Min((long)buffer.Length, sourceBytes - copied);
                        int count = input.Read(buffer, 0, wanted);
                        if (count <= 0)
                            throw new IOException("HyperWatch package file ended while staging: " + expected.RelativePath);
                        output.Write(buffer, 0, count);
                        copied += count;
                    }
                    if (input.ReadByte() != -1 || input.Length != sourceBytes)
                        throw new IOException("HyperWatch package file grew while staging: " + expected.RelativePath);
                    output.Flush(true);
                }
            }
        }

        private static void CopyPackageInventory(PackageSourceInventory inventory, string destination)
        {
            foreach (PackageFileExpectation expected in inventory.Files.Values)
            {
                string sourcePath = PackageSourcePath(inventory.Root, expected.RelativePath);
                string destinationPath = PackageSourcePath(destination, expected.RelativePath);
                CopyPackageFileBounded(sourcePath, destinationPath, expected);
            }
        }

        private sealed class HostHelperLoadException : InvalidOperationException
        {
            internal HostHelperLoadException() : base(
                "Windows could not load the HostHelper library. Verify the release ZIP and extract it to a new local folder. See Troubleshooting.") {}
        }

        private static void VerifyTrustedPackageSnapshot(string stage)
        {
            string trustScript = Path.Combine(stage, "HyperWatch.PackageTrust.ps1");
            string stagedSetup = Path.Combine(stage, "HyperWatch-Setup.exe");
            if (!File.Exists(trustScript)) throw new InvalidOperationException("HyperWatch package trust allowlist is missing.");
            if (PackageTrustSha256.Length != 64 || PackageTrustSha256.Contains("_"))
                throw new InvalidOperationException("Setup bootstrapper was not bound to a package trust allowlist at build time.");

            // The package inventory gives the bootstrapper a size bound because its
            // final bytes are produced after inventory generation. Bind every staged
            // copy back to this already-running bootstrapper before it can be retained
            // for a delayed elevated launch, including in unsigned evaluation builds.
            if (!FileSha256(stagedSetup).Equals(FileSha256(Application.ExecutablePath), StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Staged HyperWatch Setup does not match the running bootstrapper.");

            string actualTrustHash;
            using (var sha = SHA256.Create())
            using (var stream = new FileStream(trustScript, FileMode.Open, FileAccess.Read, FileShare.Read))
                actualTrustHash = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", string.Empty).ToLowerInvariant();
            if (!actualTrustHash.Equals(PackageTrustSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Package trust allowlist does not belong to this Setup bootstrapper build.");

            if (PackageSigningMode != "signed" && PackageSigningMode != "unsigned")
                throw new InvalidOperationException("Setup bootstrapper signing policy was not bound at build time.");

            string signingChecks = PackageSigningMode == "signed" ?
                "$setup=Get-AuthenticodeSignature -LiteralPath $env:HYPERWATCH_SETUP_EXE;" +
                "$trust=Get-AuthenticodeSignature -LiteralPath $env:HYPERWATCH_TRUST_SCRIPT;" +
                "if($setup.Status -ne 'Valid' -or $trust.Status -ne 'Valid'){throw 'Setup or package trust signature is not valid.'};" +
                "if(-not $setup.SignerCertificate -or -not $trust.SignerCertificate -or " +
                "$setup.SignerCertificate.Thumbprint -ne $trust.SignerCertificate.Thumbprint){throw 'Package trust signer does not match the signed Setup bootstrapper.'};"
                : string.Empty;

            string command =
                "try {" +
                "$ErrorActionPreference='Stop';" +
                signingChecks +
                "& $env:HYPERWATCH_TRUST_SCRIPT -PackagePath $env:HYPERWATCH_STAGE | Out-Null;" +
                // Exercise the actual HostHelper loader only after package trust succeeds.
                // This process exits before stage cleanup and never starts a service.
                "try {" +
                "Import-Module (Join-Path $env:HYPERWATCH_STAGE 'scripts\\HyperWatch.ChildLaunch.psm1') -ErrorAction Stop;" +
                "Initialize-HyperWatchChildLaunch;" +
                "Import-Module (Join-Path $env:HYPERWATCH_STAGE 'scripts\\HyperWatch.GatewayHost.psm1') -ErrorAction Stop;" +
                "Initialize-HyperWatchGatewayRequests" +
                "} catch {exit 41};" +
                "exit 0" +
                "} catch {[Console]::Error.WriteLine($_.Exception.Message);exit 1}";

            var psi = new ProcessStartInfo {
                FileName = WindowsPowerShellPath(),
                Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command " + QuoteArgument(command),
                WorkingDirectory = stage,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.EnvironmentVariables["HYPERWATCH_SETUP_EXE"] = Application.ExecutablePath;
            psi.EnvironmentVariables["HYPERWATCH_TRUST_SCRIPT"] = trustScript;
            psi.EnvironmentVariables["HYPERWATCH_STAGE"] = stage;

            using (var process = Process.Start(psi))
            {
                if (process == null) throw new InvalidOperationException("HyperWatch package trust verifier could not be created.");
                Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
                Task<string> stderrTask = process.StandardError.ReadToEndAsync();
                process.WaitForExit();
                Task.WaitAll(stdoutTask, stderrTask);
                if (process.ExitCode == 41) throw new HostHelperLoadException();
                if (process.ExitCode != 0)
                {
                    string detail = stderrTask.Result.Trim();
                    throw new InvalidOperationException("HyperWatch package trust verification failed" +
                        (string.IsNullOrWhiteSpace(detail) ? "." : ": " + detail));
                }
            }
        }

        private static string CreateVerifiedPackageSnapshot(string source)
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(programData) || !Directory.Exists(programData))
                throw new DirectoryNotFoundException("Windows ProgramData is unavailable for protected package staging.");
            if ((File.GetAttributes(programData) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Windows ProgramData must not be redirected for package staging.");

            string stage = Path.Combine(programData, "HyperWatch-Bootstrap-" + Guid.NewGuid().ToString("N"));
            if (IsPathWithin(stage, source) || IsPathWithin(source, stage))
                throw new InvalidOperationException("HyperWatch bootstrap staging must be isolated from the package source.");

            PackageSourceInventory inventory = InspectPackageSource(source);
            AssertPackageStagingCapacity(programData, inventory.MaximumStagingBytes);
            Directory.CreateDirectory(stage, ProtectedPackageDirectorySecurity());
            try
            {
                AssertProtectedPackageDirectory(stage);
                CopyPackageInventory(inventory, stage);
                VerifyTrustedPackageSnapshot(stage);
                return stage;
            }
            catch
            {
                try { DeleteProtectedPackageSnapshot(stage); } catch {}
                throw;
            }
        }

        private static void DeleteProtectedPackageSnapshot(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path)) return;
            Exception last = null;
            for (int attempt = 0; attempt < 10; attempt++)
            {
                try
                {
                    Directory.Delete(path, true);
                    if (!Directory.Exists(path)) return;
                }
                catch (Exception ex) { last = ex; }
                System.Threading.Thread.Sleep(100);
            }
            throw new IOException("Verified HyperWatch package staging directory remains on disk: " + path, last);
        }


#if HYPERWATCH_VISUAL_TEST
        private static readonly string[] VisualPageNames = {
            "welcome","monitoring","installation","web-access","initial-administrator",
            "system-check","review","progress","complete"
        };

        private static Dictionary<string, object> VisualCheck(string state, string name, string current, string remediation)
        {
            return new Dictionary<string, object> {
                {"state", state},
                {"name", name},
                {"current", current},
                {"required", name},
                {"remediation", remediation}
            };
        }

        private void SeedVisualProofState(string visualAction, string terminalVariant)
        {
            if (!new[] {"Install","Modify","Repair","Uninstall"}.Contains(visualAction))
                throw new ArgumentException("Unsupported visual-proof action.", "visualAction");
            if (!new[] {"success","failure","restart-required"}.Contains(terminalVariant))
                throw new ArgumentException("Unsupported visual-proof terminal state.", "terminalVariant");

            discoveryComplete = false;
            action.Items.Clear();
            action.Items.Add(visualAction);
            action.SelectedIndex = 0;
            profile.SelectedItem = "Both";
            installPath.Text = @"C:\Program Files\HyperWatch";
            dataPath.Text = @"C:\ProgramData\HyperWatch";
            siteName.Text = "HyperWatch";
            hostName.Text = "hyperwatch.contoso.local";
            appPoolName.Text = "HyperWatch";
            sitePath.Text = @"C:\ProgramData\HyperWatch-Web";
            bootstrapAdmin.Text = @"CONTOSO\Installer.Admin";

            certificate.Items.Clear();
            certificate.Items.Add(new CertificateItem(
                "hyperwatch.contoso.local",
                "0123456789ABCDEF0123456789ABCDEF01234567",
                DateTime.Now.AddDays(-30),
                DateTime.Now.AddYears(1)));
            certificate.SelectedIndex = 0;

            pendingAction = string.Empty;
            discoveryComplete = true;
            assessmentReady = true;
            RebuildPageOrder();

            systemChecks.Controls.Clear();
            systemChecks.Controls.Add(CheckRow(VisualCheck(
                "ready","Windows Server version","Windows Server 2025 Datacenter","")));
            systemChecks.Controls.Add(CheckRow(VisualCheck(
                "setup-action","IIS URL Rewrite","Signed bundled prerequisite available",
                "HyperWatch Setup will install this reviewed prerequisite.")));
            systemChecks.Controls.Add(CheckRow(VisualCheck(
                "external-review","External client trust and firewall",
                "Not fully provable from local Setup",
                "Validate client trust, DNS publication, firewall policy, and Kerberos/SPN behavior.")));

            BuildReview();
            progressStage.Text = visualAction == "Uninstall"
                ? "Removing HyperWatch — Preserving application data"
                : visualAction == "Repair"
                    ? "Repairing HyperWatch — Validating Windows services"
                    : visualAction == "Modify"
                        ? "Updating HyperWatch — Applying reviewed configuration"
                        : "Installing HyperWatch — Configuring Windows services";
            progress.Style = ProgressBarStyle.Blocks;
            progress.MarqueeAnimationSpeed = 0;
            progress.Minimum = 0;
            progress.Maximum = 100;
            progress.Value = 64;
            downloadLabel.Text = "Downloading IIS URL Rewrite Module 2 (rewrite_amd64_en-US.msi) from download.microsoft.com: 3.1 of 5.8 MB";
            downloadBar.Value = 535;
            downloadLabel.Visible = true;
            downloadBar.Visible = true;
            detailsButton.Text = "Show details";
            detailsBox.Visible = false;

            lastLogPath = @"C:\ProgramData\HyperWatch-Setup\logs\setup-visual-proof.log";
            logLink.Visible = true;
            if (terminalVariant == "failure")
            {
                resultTitle.Text = "HyperWatch Setup did not complete";
                resultTitle.ForeColor = Color.FromArgb(161, 39, 39);
                resultText.Text = "Failed stage: Configuring IIS and HTTPS" + Environment.NewLine +
                    "Rollback state: proven" + Environment.NewLine +
                    "The requested lifecycle action was rolled back. Review the setup log before retrying." + Environment.NewLine +
                    "Setup log: " + lastLogPath;
                openHyperWatchLink.Visible = false;
                launchHyperWatch.Visible = false;
                launchHyperWatch.Checked = false;
            }
            else if (terminalVariant == "restart-required")
            {
                resultTitle.Text = "Restart required to finish";
                resultTitle.ForeColor = Color.FromArgb(161, 39, 39);
                resultText.Text = "Windows prerequisite installation requires a restart before HyperWatch application mutation can continue." + Environment.NewLine + Environment.NewLine +
                    "The install resumes after the restart to complete. When you sign in again, HyperWatch Setup reopens by itself: select Resume and choose Next. HyperWatch is not installed until Setup shows the final result.";
                openHyperWatchLink.Visible = false;
                launchHyperWatch.Visible = false;
                launchHyperWatch.Checked = false;
                restartNowButton.Visible = true;
            }
            else if (visualAction == "Uninstall")
            {
                resultTitle.Text = "HyperWatch was uninstalled";
                resultTitle.ForeColor = Color.FromArgb(35, 139, 82);
                resultText.Text = "HyperWatch application services and IIS publication were removed." + Environment.NewLine +
                    "Application data and Setup-owned prerequisites were preserved.";
                openHyperWatchLink.Visible = false;
                launchHyperWatch.Visible = false;
                launchHyperWatch.Checked = false;
            }
            else
            {
                resultTitle.Text = "HyperWatch Setup completed";
                resultTitle.ForeColor = Color.FromArgb(35, 139, 82);
                resultText.Text = "The reviewed HyperWatch lifecycle action completed and post-action validation succeeded." +
                    Environment.NewLine + "HyperWatch URL: https://hyperwatch.contoso.local/";
                openHyperWatchLink.Visible = true;
                launchHyperWatch.Visible = true;
                launchHyperWatch.Checked = false;
            }
        }

        private static void CreateVisualHandles(Control root)
        {
            root.CreateControl();
            foreach (Control child in root.Controls)
                CreateVisualHandles(child);
        }

        private static void ValidateVisualContainment(Control parent, string path, List<string> errors)
        {
            if (!parent.Visible) return;
            bool scrollBoundary = parent is ScrollableControl && ((ScrollableControl)parent).AutoScroll;
            if (scrollBoundary)
            {
                var scrollable = (ScrollableControl)parent;
                if (scrollable.HorizontalScroll.Visible)
                    errors.Add(path + " requires horizontal scrolling.");
                bool contentBelow = parent.Controls.Cast<Control>().Any(child =>
                    child.Visible && child.Bottom > parent.ClientSize.Height + 4);
                if (contentBelow && !scrollable.VerticalScroll.Visible)
                    errors.Add(path + " contains unreachable below-fold controls without vertical scrolling.");
            }
            foreach (Control child in parent.Controls)
            {
                if (!child.Visible) continue;
                string childPath = path + "/" + (string.IsNullOrWhiteSpace(child.Name) ? child.GetType().Name : child.Name);
                if ((child.Name == "PageSubtitle" || child.Name == "PageNote") && child.GetPreferredSize(
                    new Size(child.Width, 0)).Height > child.ClientSize.Height)
                    errors.Add(childPath + " clips its native wrapped text.");
                if (!scrollBoundary)
                {
                    Rectangle bounds = child.Bounds;
                    const int tolerance = 8;
                    if (bounds.Left < -tolerance || bounds.Top < -tolerance ||
                        bounds.Right > parent.ClientSize.Width + tolerance ||
                        bounds.Bottom > parent.ClientSize.Height + tolerance)
                    {
                        errors.Add(childPath + " exceeds parent bounds " + parent.ClientSize +
                            " with child bounds " + bounds + ".");
                    }
                }
                ValidateVisualContainment(child, childPath, errors);
            }
        }

        private static bool NativeControlPainted(Bitmap image)
        {
            // The sentinel proves Windows painted the client surface,
            // rather than returning a successful call with a blank field.
            int painted = 0;
            int sampled = 0;
            int stepX = Math.Max(1, image.Width / 40);
            int stepY = Math.Max(1, image.Height / 12);
            for (int y = 3; y < image.Height - 3; y += stepY)
            {
                for (int x = 3; x < image.Width - 3; x += stepX)
                {
                    sampled++;
                    Color pixel = image.GetPixel(x, y);
                    if (pixel.R != 255 || pixel.G != 0 || pixel.B != 255) painted++;
                }
            }
            return sampled > 0 && painted * 100 >= sampled * 85;
        }

        private static bool NativeControlShowsText(Control input, Bitmap image)
        {
            if (string.IsNullOrWhiteSpace(input.Text)) return true;
            // An opaque EDIT/ComboBox background without rendered glyphs is not
            // acceptable visual proof. Ignore the border and combo arrow, and
            // check the text region for actual contrasting character pixels.
            int right = Math.Min(image.Width - (input is ComboBox ? 24 : 8),
                Math.Max(15, image.Width * 3 / 4));
            int ink = 0;
            // A focused native DropDownList uses the Windows selection palette:
            // white glyphs on blue. Require glyph pixels for that palette too.
            bool selectedCombo = input is ComboBox && input.Focused &&
                ((ComboBox)input).DropDownStyle == ComboBoxStyle.DropDownList;
            for (int y = 5; y < image.Height - 5; y++)
            {
                for (int x = 8; x < right; x++)
                {
                    Color pixel = image.GetPixel(x, y);
                    bool glyph = selectedCombo
                        ? pixel.R > 210 && pixel.G > 210 && pixel.B > 210
                        : pixel.R < 155 && pixel.G < 155 && pixel.B < 155;
                    if(glyph && selectedCombo)
                    {
                        Color highlight=SystemColors.Highlight;
                        bool adjacentHighlight=false;
                        for(int delta=-2;delta<=2;delta++)
                        {
                            int neighbour=x+delta;
                            if(neighbour<8 || neighbour>=right)continue;
                            Color background=image.GetPixel(neighbour,y);
                            if(Math.Abs(background.R-highlight.R)<55 &&
                               Math.Abs(background.G-highlight.G)<55 &&
                               Math.Abs(background.B-highlight.B)<55){adjacentHighlight=true;break;}
                        }
                        glyph=adjacentHighlight;
                    }
                    if (glyph && ++ink >= 8)
                        return true;
                }
            }
            return false;
        }

        private static bool NativeControlCaptured(Control input, Bitmap image)
        {
            return NativeControlPainted(image) && NativeControlShowsText(input, image);
        }

        private static IEnumerable<Control> VisibleControls(Control root)
        {
            foreach (Control child in root.Controls)
            {
                if (!child.Visible) continue;
                yield return child;
                foreach (Control descendant in VisibleControls(child))
                    yield return descendant;
            }
        }

        private static Bitmap RenderVisualBitmap(Control root)
        {
            var bitmap = new Bitmap(Math.Max(1, root.Width), Math.Max(1, root.Height));
            try
            {
                Point origin = root is Form ? ((Form)root).Location : root.PointToScreen(Point.Empty);
                Rectangle capture = new Rectangle(origin, bitmap.Size);
                if (!Screen.FromControl(root).Bounds.Contains(capture))
                    throw new InvalidOperationException("Real Setup screenshot extends beyond the interactive display.");
                using (var target = Graphics.FromImage(bitmap))
                {
                    target.CopyFromScreen(origin, Point.Empty, bitmap.Size, CopyPixelOperation.SourceCopy);
                    foreach (Control input in VisibleControls(root))
                    {
                        if (!(input is TextBoxBase) && !(input is ComboBox)) continue;
                        if (input.Width < 1 || input.Height < 1) continue;
                        Rectangle region = new Rectangle(input.PointToScreen(Point.Empty), input.Size);
                        bool fullyVisible = true;
                        for(Control ancestor=input.Parent;ancestor!=null;ancestor=ancestor.Parent)
                        {
                            if(!ancestor.RectangleToScreen(ancestor.ClientRectangle).Contains(region)){fullyVisible=false;break;}
                        }
                        if(!fullyVisible)continue;
                        region.Offset(-origin.X,-origin.Y);
                        using(var nativeImage=bitmap.Clone(region,bitmap.PixelFormat))
                        {
                            if(!NativeControlCaptured(input,nativeImage))
                            {
                                string diagnostic=Environment.GetEnvironmentVariable("HYPERWATCH_VISUAL_DIAGNOSTIC");
                                if(!string.IsNullOrWhiteSpace(diagnostic))bitmap.Save(diagnostic,System.Drawing.Imaging.ImageFormat.Png);
                                throw new InvalidOperationException("Real native Setup control text is missing from the interactive desktop screenshot: "+(input.AccessibleName ?? input.GetType().Name));
                            }
                        }
                    }
                }
                return bitmap;
            }
            catch
            {
                bitmap.Dispose();
                throw;
            }
        }

        private static void SaveVisualBitmap(Control control, string path)
        {
            // Switching WinForms scenarios can leave the previous topmost
            // window's pixels in the desktop compositor after the new HWND is
            // shown. Retry only the strict real-pixel native-text verification,
            // not other errors. The final attempt still saves the failure image.
            const int maxVisualCaptureAttempts = 4;
            string diagnostic = Path.Combine(Path.GetDirectoryName(path), "failed-native-capture.png");
            try
            {
                for (int attempt = 1; attempt <= maxVisualCaptureAttempts; attempt++)
                {
                    Environment.SetEnvironmentVariable("HYPERWATCH_VISUAL_DIAGNOSTIC",
                        attempt == maxVisualCaptureAttempts ? diagnostic : null);
                    try
                    {
                        using (var bitmap = RenderVisualBitmap(control))
                            bitmap.Save(path, System.Drawing.Imaging.ImageFormat.Png);
                        return;
                    }
                    catch (InvalidOperationException ex)
                    {
                        if (!ex.Message.StartsWith(
                            "Real native Setup control text is missing from the interactive desktop screenshot:",
                            StringComparison.Ordinal) || attempt == maxVisualCaptureAttempts)
                            throw;

                        var form = control as Form;
                        if (form != null)
                        {
                            if (!form.Visible)
                                throw new InvalidOperationException(
                                    "Native Setup visual-proof form became hidden during capture.", ex);
                            form.BringToFront();
                            form.Activate();
                        }
                        control.Invalidate(true);
                        control.Refresh();
                        Application.DoEvents();
                        Console.WriteLine("STEP12_VISUAL_CAPTURE_RETRY=" + attempt + "; reason=stale-native-text");
                        WaitForDesktopPresentation();
                    }
                }
            }
            finally
            {
                Environment.SetEnvironmentVariable("HYPERWATCH_VISUAL_DIAGNOSTIC", null);
            }
        }

        [DllImport("dwmapi.dll")]
        private static extern int DwmFlush();

        private static void WaitForDesktopPresentation()
        {
            // Finish real Windows show/hide transitions before copying pixels.
            // Capturing during the transition can record two translucent pages.
            Application.DoEvents();
            System.Threading.Thread.Sleep(350);
            DwmFlush();
            Application.DoEvents();
        }

        private static void SaveConstrainedDesktopProof(Control control, string path)
        {
            const int desktopWidth = 1366;
            const int desktopHeight = 768;
            if (control.Width > desktopWidth || control.Height > desktopHeight)
                throw new InvalidOperationException(
                    "HyperWatch Setup does not fit inside the required 1366x768 visual-proof canvas.");

            using (var desktop = new Bitmap(desktopWidth, desktopHeight))
            using (var graphics = Graphics.FromImage(desktop))
            {
                Rectangle screen=Screen.FromControl(control).Bounds;
                Rectangle capture=new Rectangle(screen.Location,new Size(desktopWidth,desktopHeight));
                if(!screen.Contains(capture) || !capture.Contains(control.Bounds))
                    throw new InvalidOperationException("The real interactive desktop cannot contain the constrained Setup screenshot.");
                graphics.CopyFromScreen(capture.Location,Point.Empty,capture.Size,CopyPixelOperation.SourceCopy);
                desktop.Save(path, System.Drawing.Imaging.ImageFormat.Png);
            }
        }

        private static void CaptureVisualScenario(
            string outputDirectory,
            string label,
            Screen targetScreen,
            bool constrainedDesktop,
            string visualAction,
            string terminalVariant,
            bool captureAllPages,
            List<string> pages,
            List<string> errors,
            List<Dictionary<string, object>> measurements)
        {
            using (var form = new SetupForm())
            {
                form.SeedVisualProofState(visualAction, terminalVariant);
                form.ShowInTaskbar = false;
                // This fixture must remain unobscured while copying actual
                // desktop pixels, including when the operator uses another app.
                form.TopMost = true;
                form.StartPosition = FormStartPosition.Manual;
                // Native EDIT and ComboBox HWNDs cannot paint reliably from
                // a window parked outside the display's virtual bounds.
                // This is an isolated visual-test process with fixture data.
                form.Location = new Point(targetScreen.Bounds.Left + 16, targetScreen.Bounds.Top + 16);
                // Only the 150 label is native OS qualification. Lower labels
                // retain the historical application-layout diagnostics on this
                // same 144-DPI desktop and never claim native 96/120-DPI proof.
                if (!NativeOnlyVisualCapture)
                {
                    if (label == "125") form.Scale(new SizeF(1.25f, 1.25f));
                }

                form.Show();
                Rectangle screen = Screen.FromControl(form).Bounds;
                form.Location = new Point(
                    screen.Left + Math.Max(0, Math.Min(16, 1366 - form.Width)),
                    screen.Top + Math.Max(0, Math.Min(16, 768 - form.Height)));
                form.Activate();
                CreateVisualHandles(form);
                Application.DoEvents();
                form.PerformLayout();
                form.Refresh();
                Application.DoEvents();
                AssertPhysicalVisualDpi(form, targetScreen, VisualCaptureDpi);

                var positions = captureAllPages
                    ? Enumerable.Range(0, form.activePageOrder.Count).ToArray()
                    : new[] { form.activePageOrder.IndexOf((int)PageKind.Complete) };
                foreach (int position in positions)
                {
                    if (position < 0) throw new InvalidOperationException("Visual-proof scenario has no Complete page.");
                    form.activePosition = position;
                    form.ShowPage(position);
                    form.PerformLayout();
                    CreateVisualHandles(form);
                    Application.DoEvents();
                    form.Refresh();
                    Application.DoEvents();

                    string pageName = terminalVariant == "success"
                        ? VisualPageNames[form.activePageOrder[position]]
                        : "result-" + terminalVariant;
                    string scenario = visualAction.ToLowerInvariant();
                    string fileName = "setup-" + label + "-" + scenario + "-" + pageName + ".png";
                    WaitForDesktopPresentation();
                    AssertPhysicalVisualDpi(form, targetScreen, VisualCaptureDpi);
                    var pagePanel = form.pages[form.activePageOrder[position]];
                    foreach (ScrollableControl scroll in pagePanel.Controls.OfType<ScrollableControl>())
                    {
                        if (scroll.AutoScroll && (scroll.AutoScrollPosition.X != 0 ||
                            scroll.AutoScrollPosition.Y != 0))
                            errors.Add("SetupForm/" + scenario + "/" + pageName +
                                " opened scrolled instead of showing its first field.");
                    }
                    CapturePhysicalBitmap(form, targetScreen, label, Path.Combine(outputDirectory, fileName), fileName, measurements, false);
                    pages.Add(fileName);

                    ValidateVisualContainment(form, "SetupForm/" + scenario + "/" + pageName, errors);
                    // Preserve actual pixels after scrolling the real page body,
                    // so review can inspect guidance below the initial viewport.
                    foreach(var scroll in pagePanel.Controls.OfType<ScrollableControl>().Where(control => control.AutoScroll && control.VerticalScroll.Visible))
                    {
                        Point previous = scroll.AutoScrollPosition;
                        scroll.AutoScrollPosition = new Point(0, scroll.VerticalScroll.Maximum);
                        WaitForDesktopPresentation();
                        string scrollDirectory = Path.Combine(outputDirectory, "below-fold");
                        Directory.CreateDirectory(scrollDirectory);
                        CapturePhysicalBitmap(form, targetScreen, label, Path.Combine(scrollDirectory, fileName), "below-fold/" + fileName, measurements, false);
                        scroll.AutoScrollPosition = new Point(-previous.X, -previous.Y);
                        WaitForDesktopPresentation();
                    }
                    if(pageName == "progress")
                    {
                        form.detailsBox.Text = "[09:00:00] Package validation: Validated package identity and started the Setup transaction." + Environment.NewLine +
                            "[09:00:01] Prerequisites: Downloading Microsoft prerequisites for IIS from download.microsoft.com. This needs internet access and can take several minutes on a slow connection." + Environment.NewLine +
                            "[09:00:02] Downloading IIS URL Rewrite Module 2 (rewrite_amd64_en-US.msi) from download.microsoft.com.";
                        form.detailsButton.PerformClick();
                        WaitForDesktopPresentation();
                        string logDirectory=Path.Combine(outputDirectory,"expanded-logs");
                        Directory.CreateDirectory(logDirectory);
                        CapturePhysicalBitmap(form, targetScreen, label, Path.Combine(logDirectory, fileName), "expanded-logs/" + fileName, measurements, false);
                        ValidateVisualContainment(form,"SetupForm/"+scenario+"/expanded-logs",errors);
                        form.detailsButton.PerformClick();
                        WaitForDesktopPresentation();
                    }

                    if (constrainedDesktop)
                    {
                        string desktopName = "setup-1366x768-" + label + "-" + scenario + "-" + pageName + ".png";
                        CapturePhysicalBitmap(form, targetScreen, label, Path.Combine(outputDirectory, desktopName), desktopName, measurements, true);
                        pages.Add(desktopName);
                    }
                    AssertPhysicalVisualDpi(form, targetScreen, VisualCaptureDpi);
                }

                if (!form.nextButton.Visible || !form.backButton.Visible || !form.cancelButton.Visible)
                    errors.Add("Wizard footer actions are not visible for " + visualAction + " / " + terminalVariant + ".");
                // Flush removal of the previous topmost HWND before
                // another scenario becomes the foreground test window.
                form.Hide();
                Application.DoEvents();
                form.Close();
                Application.DoEvents();
                DwmFlush();
            }
        }

        private static Dictionary<string, object> CaptureVisualScale(
            string outputDirectory,
            string label,
            Screen targetScreen,
            bool constrainedDesktop)
        {
            var errors = new List<string>();
            var pages = new List<string>();
            var measurements = new List<Dictionary<string, object>>();

            foreach (string visualAction in new[] {"Install","Modify","Repair","Uninstall"})
                CaptureVisualScenario(outputDirectory, label, targetScreen, constrainedDesktop, visualAction, "success", true, pages, errors, measurements);

            CaptureVisualScenario(outputDirectory, label, targetScreen, constrainedDesktop, "Install", "failure", false, pages, errors, measurements);
            CaptureVisualScenario(outputDirectory, label, targetScreen, constrainedDesktop, "Install", "restart-required", false, pages, errors, measurements);

            var result = new Dictionary<string, object> {
                {"label", label},
                {"applicationScale", label == "125" ? 1.25 : 1.0},
                {"nativeQualified", label == "150"},
                {"scalingMethod", label == "150" ? "physical-windows-display" : "application-control-scale"},
                {"windowDpi", measurements[0]["windowDpi"]},
                {"monitorDpi", measurements[0]["monitorDpi"]},
                {"dpiMeasurements", measurements.ToArray()},
                {"monitorDevice", targetScreen.DeviceName},
                {"displayWidth", targetScreen.Bounds.Width},
                {"displayHeight", targetScreen.Bounds.Height},
                {"sessionId", Process.GetCurrentProcess().SessionId},
                {"userInteractive", Environment.UserInteractive},
                {"desktopUnlocked", VisualDesktopUnlocked()},
                {"runner", Environment.GetEnvironmentVariable("RUNNER_NAME") ?? Environment.MachineName},
                {"status", errors.Count == 0 ? "PASS" : "FAIL"},
                {"pages", pages.ToArray()},
                {"errors", errors.ToArray()}
            };
            if (NativeOnlyVisualCapture)
            {
                result["applicationScale"] = 1.0;
                result["nativeQualified"] = true;
                result["scalingMethod"] = "physical-windows-display";
            }
            return result;
        }

        private static uint VisualCaptureDpi = 144;
        private static bool NativeOnlyVisualCapture;

        internal static int CaptureVisualProof(string outputDirectory, int nativeDpi = 0)
        {
            var results = new List<Dictionary<string, object>>();
            var displays = new List<Dictionary<string, object>>();
            try
            {
                Console.WriteLine("STEP12_VISUAL_DESKTOP_SESSION=" + Process.GetCurrentProcess().SessionId +
                    "; userInteractive=" + Environment.UserInteractive +
                    "; screen=" + Screen.PrimaryScreen.Bounds);
                if (string.IsNullOrWhiteSpace(outputDirectory))
                    throw new ArgumentException("Visual-proof output directory is required.", "outputDirectory");
                if (nativeDpi != 0 && nativeDpi != 96 && nativeDpi != 120 && nativeDpi != 144)
                    throw new ArgumentException("Native visual DPI must be 96, 120 or 144.", "nativeDpi");
                NativeOnlyVisualCapture = nativeDpi != 0;
                VisualCaptureDpi = NativeOnlyVisualCapture ? (uint)nativeDpi : 144u;

                Directory.CreateDirectory(outputDirectory);
                Environment.SetEnvironmentVariable("HYPERWATCH_VISUAL_PROOF", "true");

                if (Process.GetCurrentProcess().SessionId == 0 || !Environment.UserInteractive || !VisualDesktopUnlocked())
                    throw new InvalidOperationException("BLOCKED: An unlocked interactive Windows desktop is required.");
                var screens = Screen.AllScreens;
                foreach (var screen in screens)
                {
                    using (var probe = new Form())
                    {
                        probe.StartPosition = FormStartPosition.Manual;
                        probe.Location = new Point(screen.Bounds.Left + 16, screen.Bounds.Top + 16);
                        uint monitorDpiX, monitorDpiY;
                        var monitor = MonitorFromWindow(probe.Handle, 2);
                        if (GetDpiForMonitor(monitor, 0, out monitorDpiX, out monitorDpiY) != 0)
                            throw new InvalidOperationException("BLOCKED: Effective monitor DPI cannot be measured.");
                        AssertPhysicalVisualDpi(probe, screen, monitorDpiX);
                        displays.Add(new Dictionary<string, object> {
                            {"monitorDevice", screen.DeviceName}, {"monitorDpi", monitorDpiX},
                            {"windowDpi", GetDpiForWindow(probe.Handle)},
                            {"displayWidth", screen.Bounds.Width}, {"displayHeight", screen.Bounds.Height}
                        });
                    }
                }
                var missing = new[] {144u}.Where(dpi => !displays.Any(display => (uint)display["monitorDpi"] == dpi && (int)display["displayWidth"] >= 1366 && (int)display["displayHeight"] >= 768)).ToArray();
                if (NativeOnlyVisualCapture)
                    missing = new[] {VisualCaptureDpi}.Where(dpi => !displays.Any(display => (uint)display["monitorDpi"] == dpi && (int)display["displayWidth"] >= 1366 && (int)display["displayHeight"] >= 768)).ToArray();
                if (missing.Length != 0)
                    throw new InvalidOperationException("BLOCKED: Missing physical Windows display DPI " + string.Join(",", missing) +
                        ". Configure a test-owned isolated desktop; this capture never changes shared display settings.");
                var requiredScales = NativeOnlyVisualCapture ? new[] {nativeDpi * 100 / 96} : new[] {100,125,150};
                foreach (var scale in new[] {100,125,150})
                {
                    if (!requiredScales.Contains(scale)) continue;
                    uint dpi = VisualCaptureDpi;
                    var display = displays.First(value => (uint)value["monitorDpi"] == dpi && (int)value["displayWidth"] >= 1366 && (int)value["displayHeight"] >= 768);
                    var screen = screens.First(value => value.DeviceName == (string)display["monitorDevice"]);
                    results.Add(CaptureVisualScale(outputDirectory, scale.ToString(), screen, true));
                }

                var errors = results
                    .SelectMany(result => ((string[])result["errors"]))
                    .ToArray();

                var proof = new Dictionary<string, object> {
                    {"version", ProductVersion},
                    {"generatedAt", DateTime.UtcNow.ToString("o")},
                    {"formAutoScaleMode", "Dpi"},
                    {"captureMode", "interactive-desktop-pixels"},
                    {"scalingMethod", "native-144-with-application-layout-diagnostics"},
                    {"nativeQualifiedDpis", new[] {144}},
                    {"nativeUnqualifiedDpis", new[] {96,120}},
                    {"displays", displays.ToArray()},
                    {"displayConfigurationChanged", false},
                    {"baseDpi", 96},
                    {"requiredScales", new[] {100,125,150}},
                    {"constrainedViewport", "1366x768"},
                    {"results", results.ToArray()},
                    {"errors", errors},
                    {"verdict", errors.Length == 0 ? "PASS" : "FAIL"}
                };
                if (NativeOnlyVisualCapture)
                {
                    proof["scalingMethod"] = "physical-windows-display";
                    proof["nativeQualifiedDpis"] = new[] {nativeDpi};
                    proof["nativeUnqualifiedDpis"] = new[] {96,120,144}.Where(dpi => dpi != nativeDpi).ToArray();
                    proof["requiredScales"] = requiredScales;
                }

                File.WriteAllText(
                    Path.Combine(outputDirectory, "visual-proof.json"),
                    new JavaScriptSerializer().Serialize(proof),
                    new UTF8Encoding(false));

                if (errors.Length != 0)
                {
                    foreach (string error in errors) Console.Error.WriteLine(error);
                    return 1;
                }
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.ToString());
                bool blocked = ex.Message.StartsWith("BLOCKED:", StringComparison.Ordinal);
                File.WriteAllText(Path.Combine(outputDirectory, "visual-proof.json"),
                    new JavaScriptSerializer().Serialize(new Dictionary<string, object> {
                        {"verdict", blocked ? "BLOCKED" : "FAIL"}, {"errors", new[] {ex.ToString()}},
                        {"scalingMethod", "physical-windows-display"}, {"displays", displays.ToArray()},
                        {"results", results.ToArray()}, {"displayConfigurationChanged", false}
                    }), new UTF8Encoding(false));
                return blocked ? 2 : 1;
            }
            finally
            {
                Environment.SetEnvironmentVariable("HYPERWATCH_VISUAL_PROOF", null);
                VisualCaptureDpi = 144;
                NativeOnlyVisualCapture = false;
            }
        }

        [DllImport("user32.dll")]
        private static extern uint GetDpiForWindow(IntPtr hwnd);
        [DllImport("user32.dll")] private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint flags);
        [DllImport("shcore.dll")] private static extern int GetDpiForMonitor(IntPtr monitor, int type, out uint x, out uint y);
        [DllImport("user32.dll")] private static extern IntPtr GetWindowDpiAwarenessContext(IntPtr hwnd);
        [DllImport("user32.dll")] private static extern int GetAwarenessFromDpiAwarenessContext(IntPtr context);
        [DllImport("user32.dll", SetLastError=true)] private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
        [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr desktop);
        [DllImport("user32.dll", CharSet=CharSet.Unicode)] private static extern bool GetUserObjectInformation(IntPtr handle, int index, System.Text.StringBuilder value, uint length, out uint needed);

        private static bool VisualDesktopUnlocked()
        {
            var desktop = OpenInputDesktop(0, false, 1);
            if (desktop == IntPtr.Zero) return false;
            try {
                var name = new System.Text.StringBuilder(256); uint needed;
                return GetUserObjectInformation(desktop, 2, name, 512, out needed) &&
                    name.ToString().Equals("Default", StringComparison.OrdinalIgnoreCase);
            } finally { CloseDesktop(desktop); }
        }

        private static Dictionary<string, object> AssertPhysicalVisualDpi(Form form, Screen expectedScreen, uint expectedDpi)
        {
            uint x,y;
            uint windowDpi = GetDpiForWindow(form.Handle);
            bool unlocked = VisualDesktopUnlocked();
            int monitorResult = GetDpiForMonitor(MonitorFromWindow(form.Handle, 2), 0, out x, out y);
            if (!unlocked || Process.GetCurrentProcess().SessionId == 0 ||
                !Environment.UserInteractive || Screen.FromHandle(form.Handle).DeviceName != expectedScreen.DeviceName ||
                GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(form.Handle)) != 2 ||
                windowDpi != expectedDpi || monitorResult != 0 || x != expectedDpi || y != expectedDpi)
                throw new InvalidOperationException("BLOCKED: Native window/monitor DPI or unlocked desktop cannot be independently verified at " + expectedDpi + " DPI.");
            return new Dictionary<string, object> {
                {"windowDpi", windowDpi}, {"monitorDpi", x}, {"monitorDevice", expectedScreen.DeviceName},
                {"windowAwareness", GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(form.Handle))},
                {"displayWidth", expectedScreen.Bounds.Width}, {"displayHeight", expectedScreen.Bounds.Height},
                {"sessionId", Process.GetCurrentProcess().SessionId}, {"userInteractive", Environment.UserInteractive},
                {"desktopUnlocked", unlocked}, {"applicationScale", 1}, {"status", "PASS"},
                {"runner", Environment.GetEnvironmentVariable("RUNNER_NAME") ?? Environment.MachineName}
            };
        }

        private static void CapturePhysicalBitmap(Form form, Screen screen, string label, string path, string name,
            List<Dictionary<string, object>> measurements, bool constrained)
        {
            var before = AssertPhysicalVisualDpi(form, screen, VisualCaptureDpi);
            if (constrained) SaveConstrainedDesktopProof(form, path); else SaveVisualBitmap(form, path);
            var after = AssertPhysicalVisualDpi(form, screen, VisualCaptureDpi);
            before["nativeQualified"] = NativeOnlyVisualCapture || label == "150";
            before["scalingMethod"] = NativeOnlyVisualCapture || label == "150" ? "physical-windows-display" : "application-control-scale";
            before["applicationScale"] = !NativeOnlyVisualCapture && label == "125" ? 1.25 : 1.0;
            before["name"] = name;
            before["afterWindowDpi"] = after["windowDpi"];
            before["afterMonitorDpi"] = after["monitorDpi"];
            measurements.Add(before);
        }
#endif

        internal static int VerifyPackagedSource()
        {
            string snapshot = null;
            try
            {
                snapshot = CreateVerifiedPackageSnapshot(AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar));
                return 0;
            }
            catch { return 1; }
            finally
            {
                if (snapshot != null) DeleteProtectedPackageSnapshot(snapshot);
            }
        }

        internal static int StagePackageForResume()
        {
            string snapshot = null;
            try
            {
                snapshot = CreateVerifiedPackageSnapshot(AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar));
                Console.Out.WriteLine(snapshot);
                snapshot = null; // The protected resume launcher now owns cleanup.
                return 0;
            }
            catch (Exception)
            {
                Console.Error.WriteLine("HyperWatch protected resume package verification failed.");
                return 1;
            }
            finally
            {
                if (snapshot != null)
                {
                    try { DeleteProtectedPackageSnapshot(snapshot); } catch { }
                }
            }
        }

        internal static int RunUnattended(string planPath)
        {
            string snapshot = null;
            try
            {
                snapshot = CreateVerifiedPackageSnapshot(AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar));
                var args = new List<string> { "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", Path.Combine(snapshot, "scripts", "Invoke-HyperWatchUnattended.ps1"),
                    "-PlanPath", Path.GetFullPath(planPath) };
                Tuple<int,string> result = RunPowerShellAsync(args, snapshot).GetAwaiter().GetResult();
                // After a success nothing is left to resume. Otherwise the task may still be needed.
                if (result.Item1 == 0) RemoveResumeTask();
                Console.Out.WriteLine(result.Item1 == 0 ? result.Item2 : UnattendedFailureJson(result.Item2));
                return result.Item1;
            }
            catch (HostHelperLoadException ex)
            {
                Console.Out.WriteLine(new JavaScriptSerializer().Serialize(new {
                    formatVersion = 1, kind = "SetupAdmissionDiagnostic", ok = false,
                    result = "BLOCKED", phase = "HostHelperLoad", coreStatus = "NotStarted",
                    gatewayStatus = "Unverified", gatewayReady = false, installationChangesStarted = false,
                    restartRequired = false, resumeAvailable = false, message = ex.Message
                }));
                return 1;
            }
            catch (Exception)
            {
                Console.Out.WriteLine(UnattendedFailureJson(string.Empty));
                Console.Error.WriteLine("HyperWatch unattended Setup failed. Check the verified package and diagnostic result.");
                return 1;
            }
            finally
            {
                if (snapshot != null) DeleteProtectedPackageSnapshot(snapshot);
            }
        }

        private static string UnattendedFailureJson(string detail)
        {
            try
            {
                var serializer = new JavaScriptSerializer();
                var value = serializer.DeserializeObject(LastJsonLine(detail)) as Dictionary<string, object>;
                string kind = Text(value, "kind");
                string[] allowed = { "formatVersion", "kind", "ok", "result", "phase", "gatewayMode", "coreStatus", "gatewayStatus", "gatewayReady", "installationChangesStarted", "preparationStatus", "restartRequired", "resumeAvailable", "message", "nextAction", "exceptionType", "createdCertificateThumbprint", "serverRoles" };
                if (value != null && !value.Keys.Any(key => !allowed.Contains(key)) &&
                    value.ContainsKey("formatVersion") && value["formatVersion"] is int && (int)value["formatVersion"] == 1 &&
                    value.ContainsKey("ok") && value["ok"] is bool && !Bool(value, "ok") &&
                    value.ContainsKey("gatewayReady") && value["gatewayReady"] is bool && !Bool(value, "gatewayReady"))
                {
                    string mode = Text(value, "gatewayMode"), phase = Text(value, "phase");
                    bool noRestart = value.ContainsKey("restartRequired") && value["restartRequired"] is bool && !Bool(value, "restartRequired") &&
                        value.ContainsKey("resumeAvailable") && value["resumeAvailable"] is bool && !Bool(value, "resumeAvailable");
                    bool unknownRestart = value.ContainsKey("restartRequired") && value["restartRequired"] == null &&
                        value.ContainsKey("resumeAvailable") && value["resumeAvailable"] == null;
                    if (kind == "SetupAdmissionDiagnostic" && Text(value, "result") == "BLOCKED" && phase == "InstalledVersion" &&
                        Text(value, "coreStatus") == "NotStarted" && Text(value, "gatewayStatus") == "Unverified" &&
                        value.ContainsKey("installationChangesStarted") &&
                        value["installationChangesStarted"] is bool && !Bool(value, "installationChangesStarted") && noRestart)
                        return serializer.Serialize(new Dictionary<string, object> {
                            { "formatVersion", 1 }, { "kind", kind }, { "ok", false }, { "result", "BLOCKED" },
                            { "phase", phase }, { "coreStatus", "NotStarted" }, { "gatewayStatus", "Unverified" },
                            { "gatewayReady", false }, { "installationChangesStarted", false },
                            { "restartRequired", false }, { "resumeAvailable", false },
                            { "message", "Repair and Modify require the same HyperWatch version as the installed application." }
                        });
                    if (kind == "SetupAdmissionDiagnostic" && Text(value, "result") == "BLOCKED" && phase == "ServicesDisabled" &&
                        Text(value, "coreStatus") == "NotStarted" && Text(value, "gatewayStatus") == "Unverified" &&
                        value.ContainsKey("installationChangesStarted") &&
                        value["installationChangesStarted"] is bool && !Bool(value, "installationChangesStarted") && noRestart)
                        return serializer.Serialize(new Dictionary<string, object> {
                            { "formatVersion", 1 }, { "kind", kind }, { "ok", false }, { "result", "BLOCKED" },
                            { "phase", phase }, { "coreStatus", "NotStarted" }, { "gatewayStatus", "Unverified" },
                            { "gatewayReady", false }, { "installationChangesStarted", false },
                            { "restartRequired", false }, { "resumeAvailable", false },
                            { "message", "HyperWatch services are disabled. Nothing was changed." },
                            { "nextAction", "Set the HyperWatch services to Automatic, then run Setup again. After a failed restore, run Repair instead, or the restore again if Repair is refused." }
                        });
                    if (kind == "SetupAdmissionDiagnostic" && Text(value, "result") == "BLOCKED" && phase == "PendingRestart" &&
                        Text(value, "coreStatus") == "NotStarted" && Text(value, "gatewayStatus") == "Unverified" &&
                        value.ContainsKey("installationChangesStarted") &&
                        value["installationChangesStarted"] is bool && !Bool(value, "installationChangesStarted") &&
                        Bool(value, "restartRequired") &&
                        value.ContainsKey("resumeAvailable") && value["resumeAvailable"] is bool && !Bool(value, "resumeAvailable"))
                        return serializer.Serialize(new Dictionary<string, object> {
                            { "formatVersion", 1 }, { "kind", kind }, { "ok", false }, { "result", "BLOCKED" },
                            { "phase", phase }, { "coreStatus", "NotStarted" }, { "gatewayStatus", "Unverified" },
                            { "gatewayReady", false }, { "installationChangesStarted", false },
                            { "restartRequired", true }, { "resumeAvailable", false },
                            { "message", "Windows has a pending restart. Nothing was changed." },
                            { "nextAction", "Restart Windows, then run the same Install again." }
                        });
                    if (kind == "SetupAdmissionDiagnostic" && Text(value, "result") == "BLOCKED" && phase == "ServerRole" &&
                        Text(value, "coreStatus") == "NotStarted" && Text(value, "gatewayStatus") == "Unverified" &&
                        value.ContainsKey("installationChangesStarted") &&
                        value["installationChangesStarted"] is bool && !Bool(value, "installationChangesStarted") && noRestart)
                    {
                        string[] refusedRoles = { "Hyper-V", "Failover-Clustering", "AD-Domain-Services" };
                        return serializer.Serialize(new Dictionary<string, object> {
                            { "formatVersion", 1 }, { "kind", kind }, { "ok", false }, { "result", "BLOCKED" },
                            { "phase", phase }, { "coreStatus", "NotStarted" }, { "gatewayStatus", "Unverified" },
                            { "gatewayReady", false }, { "installationChangesStarted", false },
                            { "restartRequired", false }, { "resumeAvailable", false },
                            { "serverRoles", string.Join(", ", (Text(value, "serverRoles") ?? "").Split(new[] { ", " }, StringSplitOptions.None).Where(role => refusedRoles.Contains(role))) },
                            { "message", "This server has a server role that HyperWatch does not support. Nothing was changed." },
                            { "nextAction", "Install HyperWatch on a dedicated server without the Hyper-V, Failover Clustering and Active Directory Domain Services roles. A domain controller is not supported." }
                        });
                    }
                    if (kind == "SetupAdmissionDiagnostic" && Text(value, "result") == "BLOCKED" && phase == "CleanInstall" &&
                        Text(value, "coreStatus") == "NotStarted" && Text(value, "gatewayStatus") == "Unverified" &&
                        value.ContainsKey("installationChangesStarted") &&
                        value["installationChangesStarted"] is bool && !Bool(value, "installationChangesStarted") && noRestart)
                    {
                        var refusal = new Dictionary<string, object> {
                            { "formatVersion", 1 }, { "kind", kind }, { "ok", false }, { "result", "BLOCKED" },
                            { "phase", phase }, { "coreStatus", "NotStarted" }, { "gatewayStatus", "Unverified" },
                            { "gatewayReady", false }, { "installationChangesStarted", false },
                            { "restartRequired", false }, { "resumeAvailable", false },
                            { "message", "A clean Install needs absent or empty install and data folders and no existing HyperWatch installation. Nothing was changed." },
                            { "nextAction", "Use Repair or restore for the existing installation or data. After an Uninstall that kept its data, move C:\\ProgramData\\HyperWatch and every C:\\ProgramData\\HyperWatch-* folder to one protected folder, then install again." }
                        };
                        if (value.ContainsKey("createdCertificateThumbprint"))
                        {
                            string created = Text(value, "createdCertificateThumbprint");
                            refusal["message"] = "A clean Install needs absent or empty install and data folders and no existing HyperWatch installation. Installation did not start, but a local certificate was created.";
                            refusal["nextAction"] += " Remove the created certificate from the Local Computer Personal store if you do not need it.";
                            if (System.Text.RegularExpressions.Regex.IsMatch(created ?? "", @"\A[0-9A-F]{40}\z")) refusal["createdCertificateThumbprint"] = created;
                        }
                        return serializer.Serialize(refusal);
                    }
                    if (kind == "SetupAdmissionDiagnostic" && Text(value, "result") == "BLOCKED" && phase == "GatewayAdmission" &&
                        new[] { "External", "LocalManagedWsl" }.Contains(mode) && Text(value, "coreStatus") == "NotStarted" &&
                        Text(value, "gatewayStatus") == "Blocked" && value.ContainsKey("installationChangesStarted") &&
                        value["installationChangesStarted"] is bool && !Bool(value, "installationChangesStarted") &&
                        Text(value, "preparationStatus") == "NotExecuted" && noRestart)
                        return serializer.Serialize(new Dictionary<string, object> {
                            { "formatVersion", 1 }, { "kind", kind }, { "ok", false }, { "result", "BLOCKED" },
                            { "phase", phase }, { "gatewayMode", mode }, { "coreStatus", "NotStarted" },
                            { "gatewayStatus", "Blocked" }, { "gatewayReady", false }, { "installationChangesStarted", false },
                            { "preparationStatus", "NotExecuted" }, { "restartRequired", false }, { "resumeAvailable", false },
                            { "message", "The selected gateway cannot be installed by Setup yet. Monitoring can be installed independently with Core only." },
                            { "nextAction", "Choose Core only, or complete gateway qualification before retrying." }
                        });
                    if (kind == "SetupFailureDiagnostic" && Text(value, "result") == "FAILED" &&
                        new[] { "PlanValidation", "Certificate", "Lifecycle" }.Contains(phase) &&
                        Text(value, "gatewayStatus") == "Unverified" && Text(value, "coreStatus") == (phase == "Lifecycle" ? "Unknown" : "NotStarted") &&
                        value.ContainsKey("installationChangesStarted") &&
                        (phase == "PlanValidation" ? (value["installationChangesStarted"] is bool && !Bool(value, "installationChangesStarted")) : value["installationChangesStarted"] == null) &&
                        (phase == "Lifecycle" ? unknownRestart : noRestart))
                        return serializer.Serialize(new Dictionary<string, object> {
                            { "formatVersion", 1 }, { "kind", kind }, { "ok", false }, { "result", "FAILED" },
                            { "phase", phase }, { "coreStatus", phase == "Lifecycle" ? "Unknown" : "NotStarted" },
                            { "gatewayStatus", "Unverified" }, { "gatewayReady", false },
                            { "installationChangesStarted", phase == "PlanValidation" ? (object)false : null },
                            { "restartRequired", phase == "Lifecycle" ? null : (object)false }, { "resumeAvailable", phase == "Lifecycle" ? null : (object)false },
                            { "message", "Setup could not continue. Check the protected plan and setup logs before retrying." }
                        });
                }
            }
            catch { /* Return a fixed failure record; raw process detail is not a diagnostic contract. */ }
            return new JavaScriptSerializer().Serialize(new Dictionary<string, object> {
                { "formatVersion", 1 }, { "kind", "SetupFailureDiagnostic" }, { "ok", false },
                { "result", "FAILED" }, { "phase", "PackageOrProcess" }, { "coreStatus", "Unknown" },
                { "gatewayStatus", "Unverified" }, { "gatewayReady", false },
                { "installationChangesStarted", null }, { "restartRequired", null }, { "resumeAvailable", null },
                { "message", "Setup could not establish a valid failure diagnostic. Check the verified package and setup logs." }
            });
        }

        private static string QuoteArgument(string value)
        {
            if (value == null) return "\"\"";
            if (value.Length > 0 && value.All(c => !char.IsWhiteSpace(c) && c != '"')) return value;

            var b = new StringBuilder();
            b.Append('"');
            int slashes = 0;
            foreach (char c in value)
            {
                if (c == '\\') { slashes++; continue; }
                if (c == '"')
                {
                    b.Append('\\', slashes * 2 + 1);
                    b.Append('"');
                    slashes = 0;
                    continue;
                }
                if (slashes > 0) { b.Append('\\', slashes); slashes = 0; }
                b.Append(c);
            }
            if (slashes > 0) b.Append('\\', slashes * 2);
            b.Append('"');
            return b.ToString();
        }
    }

    internal static class Program
    {
        private const string UnsupportedPlatform = "HyperWatch Setup requires Windows Server 2025 x64.";

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct OsVersionInfo
        {
            internal uint Size, Major, Minor, Build, PlatformId;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
            internal string ServicePack;
            internal ushort ServicePackMajor, ServicePackMinor, SuiteMask;
            internal byte ProductType, Reserved;
        }

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int RtlGetVersion(ref OsVersionInfo version);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int MessageBoxW(IntPtr owner, string text, string caption, uint type);

        private static bool MatchesSetupPlatform(bool is64Bit, uint major, uint minor, uint build, byte productType)
        {
            const byte DomainController = 2, Server = 3;
            // Windows 11 24H2 shares the Windows Server 2025 build number.
            return is64Bit && major == 10 && minor == 0 && build == 26100 &&
                (productType == DomainController || productType == Server);
        }

        private static bool IsSupportedSetupPlatform()
        {
            var version = new OsVersionInfo { Size = (uint)Marshal.SizeOf(typeof(OsVersionInfo)) };
            return RtlGetVersion(ref version) == 0 &&
                MatchesSetupPlatform(Environment.Is64BitOperatingSystem && Environment.Is64BitProcess,
                    version.Major, version.Minor, version.Build, version.ProductType);
        }

        [STAThread]
        private static int Main(string[] args)
        {
            if (args.Length == 1 && args[0] == "--verify-package")
                return SetupForm.VerifyPackagedSource();
            if (args.Length == 1 && args[0] == "--stage-package-for-resume")
                return SetupForm.StagePackageForResume();
#if HYPERWATCH_VISUAL_TEST
            if (args.Length == 2 && args[0] == "--capture-visual")
                return SetupForm.CaptureVisualProof(args[1]);
            int nativeDpi;
            if (args.Length == 3 && args[0] == "--capture-native-visual" && int.TryParse(args[2], out nativeDpi))
                return SetupForm.CaptureVisualProof(args[1], nativeDpi);
#endif
            bool unattended = args.Length == 2 && args[0] == "--unattended";
            if (!unattended && args.Length != 0) return 2;

            // Block unsupported hosts before Setup stages a package or launches scripts.
            if (!IsSupportedSetupPlatform())
            {
                if (unattended)
                {
                    Console.Out.WriteLine(new JavaScriptSerializer().Serialize(new {
                        formatVersion = 1, kind = "SetupAdmissionDiagnostic", ok = false,
                        result = "BLOCKED", phase = "Platform", coreStatus = "NotStarted",
                        gatewayStatus = "Unverified", gatewayReady = false, installationChangesStarted = false,
                        restartRequired = false, resumeAvailable = false, message = UnsupportedPlatform
                    }));
                }
                else
                {
                    // The platform check runs before an owner window exists.
                    const uint MB_ICONWARNING = 0x30, MB_SETFOREGROUND = 0x10000;
                    MessageBoxW(IntPtr.Zero, UnsupportedPlatform, "HyperWatch Setup", MB_ICONWARNING | MB_SETFOREGROUND);
                }
                return 1;
            }

            if (unattended)
                return SetupForm.RunUnattended(args[1]);
            // A relaunch after a requested restart is one-time; remove its logon task.
            SetupForm.RemoveResumeTask();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm());
            return 0;
        }
    }
}
