using System.Reflection;
using System.Windows;

namespace WFR.App;

public partial class HelpWindow : Window
{
    public HelpWindow()
    {
        InitializeComponent();

        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "ismeretlen";
        VersionTextBlock.Text = $"WFR verzió: {version}";
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
