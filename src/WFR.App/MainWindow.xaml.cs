using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;
using WFR.Core.Case;
using WFR.Core.Collectors;
using WFR.Core.Localization;
using WFR.Core.Reporting;
using WFR.Core.Sensitive;

namespace WFR.App;

public partial class MainWindow : Window
{
    private string? _lastReportPath;

    public MainWindow()
    {
        InitializeComponent();
        OutputDirectoryTextBox.Text = AppContext.BaseDirectory;
        LanguageComboBox.SelectedIndex = Loc.English ? 1 : 0;
        ApplyLanguage();
    }

    private void LanguageComboBox_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        Loc.English = LanguageComboBox.SelectedIndex == 1;
        ApplyLanguage();
    }

    private void ApplyLanguage()
    {
        HelpButton.Content = Loc.T("Súgó", "Help");
        CaseIdLabel.Content = Loc.T("Ügyazonosító:", "Case ID:");
        InvestigatorLabel.Content = Loc.T("Vizsgáló neve:", "Examiner name:");
        OutputLabel.Content = Loc.T("Kimeneti mappa:", "Output folder:");
        BrowseButton.Content = Loc.T("Tallózás...", "Browse...");
        PasswordLabel.Content = Loc.T("Érzékeny adatok titkosító jelszava:", "Encryption password:");
        ConfirmLabel.Content = Loc.T("Jelszó megerősítése:", "Confirm password:");
        PasswordHintText.Text = Loc.T(
            "Min. 8 karakter, kis- és nagybetű, valamint szám szükséges. Csak akkor kerül felhasználásra, ha a futás érzékeny találatot (jelszó/Wi-Fi kulcs) hoz.",
            "At least 8 characters with lowercase, uppercase and a digit. Used only if the run produces a sensitive finding (password/Wi-Fi key).");
        StartButton.Content = Loc.T("Vizsgálat indítása", "Start examination");
        OpenReportButton.Content = Loc.T("Riport megnyitása", "Open report");
        AuthorText.Text = Loc.T("Készítette: Bálint Szabolcs", "Created by Bálint Szabolcs");
    }

    private void BrowseOutputDirectory_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            InitialDirectory = OutputDirectoryTextBox.Text,
            Title = Loc.T("Kimeneti mappa kiválasztása", "Select output folder"),
        };

        if (dialog.ShowDialog(this) == true && dialog.FolderName is not null)
        {
            OutputDirectoryTextBox.Text = dialog.FolderName;
        }
    }

    private async void StartButton_Click(object sender, RoutedEventArgs e)
    {
        var caseId = CaseIdTextBox.Text.Trim();
        var investigator = InvestigatorTextBox.Text.Trim();
        var outputRoot = OutputDirectoryTextBox.Text.Trim();

        if (string.IsNullOrEmpty(caseId) || string.IsNullOrEmpty(investigator))
        {
            MessageBox.Show(this, Loc.T("Az ügyazonosító és a vizsgáló neve kötelező.", "Case ID and examiner name are required."), "WFR",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        // Projektterv 2./3. fejezet: az érzékeny találatok titkosító jelszavát kötelezően,
        // kétszeri bevitellel és komplexitás-ellenőrzéssel kell bekérni az ügy indításakor.
        // A jelszó csak a memóriában él ebben a metódusban - sehova nem íródik ki.
        var encryptionPassword = EncryptionPasswordBox.Password;
        var encryptionPasswordConfirm = EncryptionPasswordConfirmBox.Password;

        if (encryptionPassword != encryptionPasswordConfirm)
        {
            MessageBox.Show(this, Loc.T("A két jelszómező nem egyezik.", "The two passwords do not match."), "WFR",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var passwordProblems = PasswordPolicy.Validate(encryptionPassword);
        if (passwordProblems.Count > 0)
        {
            MessageBox.Show(this, Loc.T("A titkosító jelszó nem felel meg a követelménynek:\n", "The encryption password does not meet the requirements:\n") + string.Join("\n", passwordProblems), "WFR",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        StartButton.IsEnabled = false;
        LanguageComboBox.IsEnabled = false; // a nyelv egy futáson belül nem változhat
        OpenReportButton.IsEnabled = false;
        StatusTextBox.Clear();
        AppendStatus(Loc.T("Vizsgálat indítása...", "Starting examination..."));

        try
        {
            var context = CaseContext.Create(caseId, investigator, outputRoot);
            var templatePath = Path.Combine(AppContext.BaseDirectory, "Templates", Loc.T("report-hu.html", "report-en.html"));
            var rulesPath = Path.Combine(AppContext.BaseDirectory, "Config", "rules.json");

            // AV-interferencia (3. fejezet) csak a WFR saját könyvtárára és az induló ügykönyvtárára
            // vonatkozó Defender-észleléseket vizsgálja.
            string[] ownPathsToWatch = [AppContext.BaseDirectory, context.CaseDirectory];

            ICollector[] collectors =
            [
                new SystemInfoCollector(),
                new SecuritySoftwareCollector(context.StartedAtUtc, ownPathsToWatch),
                new UsersCollector(),
                new ProcessesCollector(),
                new NetworkCollector(),
                new WifiCollector(),
                new InstalledAppsCollector(),
                new UsbAndRecentUseCollector(),
                new BrowserCollector(),
                new CommunicationCollector(),
                new RemoteAccessCollector(),
                new StorageSyncCollector(),
                new CryptoWalletTriageCollector(rulesPath),
                new RegistryEventLogCollector(),
            ];
            var runner = new CaseRunner(collectors, templatePath);

            var result = await runner.RunAsync(context, encryptionPassword, CancellationToken.None);

            foreach (var output in result.ModuleOutputs)
            {
                AppendStatus($"- {output.Result.ModuleName}: {ReportRenderer.StatusLabel(output.Result.Status)} ({output.Result.FindingCount} {Loc.T("találat", "findings")})");
            }

            AppendStatus(Loc.T($"Kész. Ügykönyvtár: {context.CaseDirectory}", $"Done. Case folder: {context.CaseDirectory}"));
            AppendStatus(Loc.T($"Riport: {result.ReportHtmlPath}", $"Report: {result.ReportHtmlPath}"));
            AppendStatus($"Manifest: {result.ManifestJsonPath}");

            _lastReportPath = result.ReportHtmlPath;
            OpenReportButton.IsEnabled = true;
        }
        catch (Exception ex)
        {
            AppendStatus(Loc.T($"HIBA: {ex.Message}", $"ERROR: {ex.Message}"));

            // Projektterv 2. fejezet: megszakadt futás esetén, ha a kimenet még írható volt,
            // a CaseRunner megkísérel egy explicit "RÉSZLEGES - NEM VÉGLEGES" összesítőt írni -
            // ha ez sikerült, a vizsgálót erre kifejezetten fel kell hívni, hogy tudja, hol
            // keresse a futás közben addig összegyűjtött, de nem végleges adatokat.
            if (!string.IsNullOrEmpty(caseId))
            {
                var partialCandidates = Directory.Exists(Path.Combine(outputRoot, "Cases", caseId))
                    ? Directory.EnumerateFiles(Path.Combine(outputRoot, "Cases", caseId), "RESZLEGES-NEM-VEGLEGES-osszesito.json", SearchOption.AllDirectories)
                    : [];
                var partialPath = partialCandidates.OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
                if (partialPath is not null)
                {
                    AppendStatus(Loc.T($"A futás megszakadt, de a kimenet addig írható volt - RÉSZLEGES, NEM VÉGLEGES összesítő készült: {partialPath}", $"The run was interrupted, but the output was writable until then - a PARTIAL, NOT FINAL summary was written: {partialPath}"));
                }
            }
        }
        finally
        {
            StartButton.IsEnabled = true;
            LanguageComboBox.IsEnabled = true;
            EncryptionPasswordBox.Clear();
            EncryptionPasswordConfirmBox.Clear();
        }
    }

    private void HelpButton_Click(object sender, RoutedEventArgs e)
    {
        Window helpWindow = Loc.English ? new HelpWindowEn() : new HelpWindow();
        helpWindow.Owner = this;
        helpWindow.ShowDialog();
    }

    private void OpenReportButton_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReportPath is null)
        {
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(_lastReportPath) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            // Pl. nincs alapértelmezett böngésző-társítás a gépen - ez sosem omlaszthatja
            // össze a teljes alkalmazást, csak jelezze a riport elérési útját.
            MessageBox.Show(this,
                Loc.T($"A riportot nem sikerült automatikusan megnyitni ({ex.Message}).\n\nElérési út:\n{_lastReportPath}", $"The report could not be opened automatically ({ex.Message}).\n\nPath:\n{_lastReportPath}"),
                "WFR", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void AppendStatus(string line)
    {
        StatusTextBox.AppendText(line + Environment.NewLine);
        StatusTextBox.ScrollToEnd();
    }
}
