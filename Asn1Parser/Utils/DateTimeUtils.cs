using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace SysadminsLV.Asn1Parser.Utils;

static class DateTimeUtils {
    public static ReadOnlySpan<Byte> Encode(DateTime time, Boolean UTC) {
        String format = UTC
            ? UTCFormat
            : GtFormat;
        String preValue = time.ToUniversalTime().ToString(format + "Z", CultureInfo.InvariantCulture);
        Byte[] rawData = new Byte[preValue.Length];
        for (Int32 index = 0; index < preValue.Length; index++) {
            Char element = preValue[index];
            rawData[index] = Convert.ToByte(element);
        }
        return rawData;
    }
    // rawData is pure value without header
    public static DateTime Decode(Asn1Reader asn, Boolean allowTimeZone, Boolean allowFractions) {
        var SB = new StringBuilder();
        for (Int32 i = asn.PayloadStartOffset; i < asn.PayloadStartOffset + asn.PayloadLength; i++) {
            SB.Append(Convert.ToChar(asn[i]));
        }

        return extractDateTime(SB.ToString(), allowTimeZone, allowFractions);
    }
    
    /// <summary>
    /// Adjusts the specified <see cref="DateTime"/> to align with the provided <see cref="TimeZoneInfo"/>.
    /// </summary>
    /// <param name="dateTime">
    /// The <see cref="DateTime"/> value to be adjusted.
    /// </param>
    /// <param name="zone">
    /// The <see cref="TimeZoneInfo"/> representing the time zone to which the <paramref name="dateTime"/> should be coerced.
    /// If <c>null</c>, the local time zone is assumed.
    /// </param>
    /// <returns>
    /// A <see cref="DateTime"/> instance adjusted to the specified or assumed time zone.
    /// If the time zone offset is zero, the returned <see cref="DateTime"/> is set to UTC.
    /// </returns>
    public static DateTime CoerceDateTimeFromTimeZone(DateTime dateTime, TimeZoneInfo? zone) {
        if (dateTime.Kind == DateTimeKind.Utc) {
            return dateTime;
        }

        if (zone is null) {
            // assume local time zone if dateTime is not UTC and zone is null
            return DateTime.SpecifyKind(dateTime, DateTimeKind.Local);
        }

        // if zone is explicitly specified, but its offset against UTC is zero, we do not encode zone.
        if (zone.BaseUtcOffset.TotalMinutes == 0) {
            return DateTime.SpecifyKind(dateTime, DateTimeKind.Utc);
        }

        return TimeZoneInfo.ConvertTimeToUtc(dateTime, zone);
    }
    static DateTime extractDateTime(String strValue, Boolean allowTimeZone, Boolean allowFractions) {
        Boolean hasZone = tryExtractZoneShift(strValue, out Int32 hours, out Int32 minutes, out Int32 zoneDelimiter);
        if (hasZone && !allowTimeZone) {
            throw new InvalidDataException("ASN.1 DateTime has time zone information, but time zone is not allowed.");
        }
        Boolean hasFractions = tryExtractFractions(strValue, zoneDelimiter, out Int32 msDelimiter, out Int32 milliseconds);
        if (hasFractions && !allowFractions) {
            throw new InvalidDataException("ASN.1 DateTime has time fractions, but time fractions are not allowed.");
        }

        DateTime retValue = extractDateTime(strValue, msDelimiter, zoneDelimiter);
        if (hasZone) {
            TimeZoneInfo zone = bindZone(hours, minutes);
            retValue = TimeZoneInfo.ConvertTimeToUtc(retValue, zone).ToLocalTime();
        } else {
            retValue = DateTime.SpecifyKind(retValue, DateTimeKind.Utc).ToLocalTime();
        }
        retValue = retValue.AddMilliseconds(milliseconds);

        return retValue;
    }
    static DateTime extractDateTime(String strValue, Int32 msDelimiter, Int32 zoneDelimiter) {
        String rawString;
        if (msDelimiter < 0 && zoneDelimiter < 0) {
            // Zulu time zone, no milliseconds
            rawString = strValue;
        } else if (msDelimiter < 0) {
            // Custom time zone, no milliseconds
            rawString = strValue.Substring(0, zoneDelimiter);
        } else {
            // Milliseconds
            rawString = strValue.Substring(0, msDelimiter);
        }

        return rawString.Length switch {
            12 => parseExactUtc(rawString, UTCFormat),
            14 => DateTime.ParseExact(rawString, GtFormat, CultureInfo.InvariantCulture),
            _ => throw new ArgumentException("Time zone suffix is not valid.")
        };
    }
    static Boolean tryExtractZoneShift(String strValue, out Int32 hours, out Int32 minutes, out Int32 delimiterIndex) {
        if (strValue.EndsWith("Z")) {
            delimiterIndex = strValue.IndexOf('Z');
            hours = minutes = 0;
            return false;
        }

        if (strValue.Contains('+')) {
            delimiterIndex = strValue.IndexOf('+');
            hours = Int32.Parse(strValue.Substring(delimiterIndex, 3));
        } else if (strValue.Contains('-')) {
            delimiterIndex = strValue.IndexOf('-');
            hours = -Int32.Parse(strValue.Substring(delimiterIndex, 3));
        } else {
            throw new InvalidDataException("ASN.1 DateTime has missing time zone identifier.");
        }
        minutes = strValue.Length > delimiterIndex + 3
            ? -Int32.Parse(strValue.Substring(delimiterIndex + 3, 2))
            : 0;

        return true;
    }
    static Boolean tryExtractFractions(String strValue, Int32 zoneDelimiter, out Int32 msDelimiter, out Int32 milliseconds) {
        msDelimiter = -1;
        milliseconds = 0;
        if (!strValue.Contains(".")) {
            return false;
        }
        msDelimiter = strValue.IndexOf('.');
        Int32 precisionLength = zoneDelimiter > 0
            ? zoneDelimiter - msDelimiter - 1
            : strValue.Length - msDelimiter - 1;
        // milliseconds decimal part
        Int32 msNumber = Int32.Parse(strValue.Substring(msDelimiter + 1, precisionLength));
        // if precision length is 1, then msNumber represents milliseconds * 100
        // if precision length is 2, then msNumber represents milliseconds * 10
        // if precision length is 3, then msNumber represents milliseconds * 1
        // we can get this by: 100 * msNumber / 10 ^ precisionLength
        milliseconds = (Int32)(msNumber / Math.Pow(10, precisionLength) * 1000);

        return true;
    }
    static DateTime parseExactUtc(String strValue, params String[] format) {
        // fix: .NET 'yy' format works in range between 1930-2030. As per RFC5280,
        // dates must be between 1950-2049. In .NET, years between 30 and 50 are treated
        // as 1930-1950, while it should be 2030-2050. So, fix the range between 30 and 50
        // by adding a century.
        var dateTime = DateTime.ParseExact(strValue, format, CultureInfo.InvariantCulture, DateTimeStyles.None);
        // not inclusive. Starting with 2050, GeneralizedTime is used, so 50+ values will go
        // to 21st century as in .NET
        if (dateTime.Year < 1950) {
            dateTime = dateTime.AddYears(100);
        }
        return dateTime;
    }
    static TimeZoneInfo bindZone(Int32 hours, Int32 minutes) {
        foreach (TimeZoneInfo zone in TimeZoneInfo.GetSystemTimeZones().Where(zone => zone.BaseUtcOffset.Hours == hours && zone.BaseUtcOffset.Minutes == minutes)) {
            return zone;
        }
        return TimeZoneInfo.FindSystemTimeZoneById("Greenwich Standard Time");
    }

    #region Constants
    const String UTCFormat        = "yyMMddHHmmss";
    const String GtFormat         = "yyyyMMddHHmmss";
    #endregion
}