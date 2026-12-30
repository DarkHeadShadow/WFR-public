namespace WFR.Core.Collectors;

/// <summary>
/// Böngésző-specifikus időbélyeg-formátumok konverziója. Megosztva a
/// <see cref="BrowserCollector"/> és a <see cref="CommunicationCollector"/> között.
/// </summary>
internal static class BrowserTimeConversion
{
    /// <summary>Chrome/Chromium epoch: mikroszekundum 1601-01-01 UTC óta.</summary>
    internal static DateTimeOffset? ChromeTimeToDateTimeOffset(long chromeMicroseconds)
    {
        if (chromeMicroseconds <= 0)
        {
            return null;
        }

        try
        {
            var epoch = new DateTimeOffset(1601, 1, 1, 0, 0, 0, TimeSpan.Zero);
            return epoch.AddTicks(chromeMicroseconds * 10);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>Firefox (moz_places) epoch: mikroszekundum 1970-01-01 UTC (Unix epoch) óta.</summary>
    internal static DateTimeOffset? FirefoxTimeToDateTimeOffset(long unixMicroseconds)
    {
        if (unixMicroseconds <= 0)
        {
            return null;
        }

        try
        {
            return DateTimeOffset.FromUnixTimeMilliseconds(unixMicroseconds / 1000);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}
