using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;
using WFR.Core.Case;
using WFR.Core.Collectors;
using WFR.Core.Sensitive;

namespace WFR.App;

public partial class MainWindow : Window
{
    private string? _lastReportPath;

    public MainWindow()
    {
        InitializeComponent();
        OutputDirectoryTextBox.Text = AppContext.BaseDirectory;
    }

    private void BrowseOutputDirectory_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            InitialDirectory = OutputDirectoryTextBox.Text,
            Title = "Kimeneti mappa kiválasztása",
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
            MessageBox.Show(this, "Az ügyazonosító és a vizsgáló neve kötelező.", "WFR",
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
            MessageBox.Show(this, "A két jelszómező nem egyezik.", "WFR",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var passwordProblems = PasswordPolicy.Validate(encryptionPassword);
        if (passwordProblems.Count > 0)
        {
            MessageBox.Show(this, "A titkosító jelszó nem felel meg a követelménynek:\n" + string.Join("\n", passwordProblems), "WFR",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        StartButton.IsEnabled = false;
        OpenReportButton.IsEnabled = false;
        StatusTextBox.Clear();
        AppendStatus("Vizsgálat indítása...");

        try
        {
            var context = CaseContext.Create(caseId, investigator, outputRoot);
            var templatePath = Path.Combine(AppContext.BaseDirectory, "Templates", "report-hu.html");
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
                AppendStatus($"- {output.Result.ModuleName}: {output.Result.Status} ({output.Result.FindingCount} találat)");
            }

            AppendStatus($"Kész. Ügykönyvtár: {context.CaseDirectory}");
            AppendStatus($"Riport: {result.ReportHtmlPath}");
            AppendStatus($"Manifest: {result.ManifestJsonPath}");

            _lastReportPath = result.ReportHtmlPath;
            OpenReportButton.IsEnabled = true;
        }
        catch (Exception ex)
        {
            AppendStatus($"HIBA: {ex.Message}");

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
                    AppendStatus($"A futás megszakadt, de a kimenet addig írható volt - RÉSZLEGES, NEM VÉGLEGES összesítő készült: {partialPath}");
                }
            }
        }
        finally
        {
            StartButton.IsEnabled = true;
            EncryptionPasswordBox.Clear();
            EncryptionPasswordConfirmBox.Clear();
        }
    }

    private void HelpButton_Click(object sender, RoutedEventArgs e)
    {
        var helpWindow = new HelpWindow { Owner = this };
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
                $"A riportot nem sikerült automatikusan megnyitni ({ex.Message}).\n\nElérési út:\n{_lastReportPath}",
                "WFR", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void AppendStatus(string line)
    {
        StatusTextBox.AppendText(line + Environment.NewLine);
        StatusTextBox.ScrollToEnd();
    }
}
