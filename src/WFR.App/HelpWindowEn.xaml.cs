using System.Reflection;
using System.Windows;

namespace WFR.App;

public partial class HelpWindowEn : Window
{
    public HelpWindowEn()
    {
        InitializeComponent();

        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "unknown";
        VersionTextBlock.Text = $"WFR version: {version}";
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
