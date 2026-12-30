using System.IO;
using System.Windows;
using System.Windows.Threading;
using WFR.Core.Localization;

namespace WFR.App;

public partial class App : Application
{
    public App()
    {
        // Alapértelmezés a Windows nyelve szerint; a főablakban átváltható. Nem mentjük el,
        // mert a WFR a vizsgált gépre nem ír beállítást.
        Loc.English = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName != "hu";

        // Projektterv 1./9. fejezet: a WFR helyszíni bevetés közben fut - egy váratlan,
        // kezeletlen kivétel (pl. hiányzó böngésző-társítás) sosem omlaszthatja össze
        // csendben a folyamatban lévő vizsgálatot; legalább egy hibaüzenetet kell adnia.
        // Három szintű védelem (v4.6, "hibakezelés finomítása" - 6. fejezet):
        // 1. DispatcherUnhandledException - az UI-szálon (gombkattintás/async folytatás)
        //    keletkező hiba, a program itt tud ténylegesen TOVÁBB futni (e.Handled=true).
        // 2. AppDomain.UnhandledException - védőháló bármilyen HÁTTÉRSZÁLON keletkező,
        //    a Dispatcher mellett elhaladó kivételre; ilyenkor a folyamat a .NET
        //    futtatókörnyezet szerint MINDENKÉPP leáll, de legalább kap egy érthető
        //    üzenetet és egy diagnosztikai naplófájlt, nem tűnik el nyomtalanul.
        // 3. TaskScheduler.UnobservedTaskException - soha meg nem figyelt (await nélküli)
        //    Task-hiba naplózása, hogy ne vesszen el csendben.
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnAppDomainUnhandledException;
        System.Threading.Tasks.TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        WriteCrashLog(e.Exception, "DispatcherUnhandledException");
        MessageBox.Show(
            Loc.T($"Váratlan hiba történt:\n\n{e.Exception.Message}\n\nA WFR megpróbálja folytatni a futást, de a folyamatban lévő vizsgálat eredménye kétes lehet.\n\nRészletek naplózva: {LastCrashLogPath}",
                $"An unexpected error occurred:\n\n{e.Exception.Message}\n\nWFR will try to continue, but the result of the current examination may be unreliable.\n\nDetails logged to: {LastCrashLogPath}"),
            Loc.T("WFR - váratlan hiba", "WFR - unexpected error"), MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    private void OnAppDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        var ex = e.ExceptionObject as Exception;
        if (ex is not null)
        {
            WriteCrashLog(ex, "AppDomain.UnhandledException (háttérszál)");
        }

        // Ez a szint - a .NET futtatókörnyezet szabálya szerint - nem menthető meg
        // (e.IsTerminating jellemzően true), de legalább látható hibaüzenetet adunk,
        // mielőtt a folyamat kilép, ahelyett hogy nyomtalanul eltűnne.
        try
        {
            MessageBox.Show(
                Loc.T($"Súlyos, háttérszálon keletkezett hiba miatt a WFR le fog állni:\n\n{ex?.Message}\n\nRészletek naplózva: {LastCrashLogPath}",
                    $"WFR will close because of a serious background error:\n\n{ex?.Message}\n\nDetails logged to: {LastCrashLogPath}"),
                Loc.T("WFR - kritikus hiba", "WFR - critical error"), MessageBoxButton.OK, MessageBoxImage.Stop);
        }
        catch
        {
            // Ha már ez sem sikerül, nincs mit tenni - a naplófájl akkor is megpróbálódott.
        }
    }

    private void OnUnobservedTaskException(object? sender, System.Threading.Tasks.UnobservedTaskExceptionEventArgs e)
    {
        WriteCrashLog(e.Exception, "TaskScheduler.UnobservedTaskException (meg nem figyelt Task-hiba)");
        e.SetObserved();
    }

    private static string? LastCrashLogPath { get; set; }

    /// <summary>
    /// Legjobb erőfeszítés alapú, önmagát is védő naplózás - a naplóírás saját hibája
    /// sosem okozhat másodlagos összeomlást. A cél a helyszíni, offline hibakövetés:
    /// a vizsgáló a WFR mellett tudja tartani ezt a fájlt, ha a szoftvert utólag
    /// jelenteni/kivizsgálni kell.
    /// </summary>
    private static void WriteCrashLog(Exception ex, string source)
    {
        try
        {
            var crashLogDir = Path.Combine(AppContext.BaseDirectory, "crash-logs");
            Directory.CreateDirectory(crashLogDir);
            var path = Path.Combine(crashLogDir, $"crash-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss-fff}.log");
            File.WriteAllText(path,
                $"Időpont (UTC): {DateTimeOffset.UtcNow:O}{Environment.NewLine}" +
                $"Forrás: {source}{Environment.NewLine}{Environment.NewLine}" +
                ex);
            LastCrashLogPath = path;
        }
        catch
        {
            // A naplózás saját hibája nem eszkalálódhat - legfeljebb nem lesz naplófájl.
        }
    }
}
