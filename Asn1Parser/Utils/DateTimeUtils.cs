using System;
using System.Globalization;
using System.IO;
using System.Text;

namespace SysadminsLV.Asn1Parser.Utils;

static class DateTimeUtils {
    /// <summary>
    /// Encodes a <see cref="DateTime"/> value into a read-only span of bytes using a specified format.
    /// </summary>
    /// <param name="time">
    /// The <see cref="DateTime"/> value to encode.
    /// </param>
    /// <param name="utc">
    /// A boolean value indicating whether the <paramref name="time"/> should be encoded in UTC format.
    /// If <c>true</c>, the time is encoded in UTC format; otherwise, it is encoded in GeneralizedTime format.
    /// </param>
    /// <returns>
    /// A <see cref="ReadOnlySpan{T}"/> of <see cref="Byte"/> representing the encoded <paramref name="time"/>.
    /// </returns>
    public static ReadOnlySpan<Byte> Encode(DateTime time, Boolean utc) {
        String format = utc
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
    /// <summary>
    /// Decodes an ASN.1-encoded date and time value into a <see cref="DateTime"/> object.
    /// </summary>
    /// <param name="asn">The ASN.1 reader containing the encoded date and time value.</param>
    /// <param name="type">The ASN.1 type of the encoded value, such as <c>UTCTime</c> or <c>GeneralizedTime</c>.</param>
    /// <param name="isRfcTimeFormat">
    /// When this method returns, contains a value indicating whether the decoded time is in RFC-compliant format.
    /// </param>
    /// <returns>A <see cref="DateTime"/> object representing the decoded date and time value.</returns>
    /// <exception cref="InvalidDataException">
    /// Thrown when the encoded value is invalid, improperly formatted, or outside the valid range for a <see cref="DateTime"/>.
    /// </exception>
    public static DateTime Decode(Asn1Reader asn, Asn1Type type, out Boolean isRfcTimeFormat) {
        String text = Encoding.ASCII.GetString(asn.GetPayloadAsMemory().ToArray());
        Boolean isZulu = text.Length > 0 && text[text.Length - 1] == 'Z';
        if (type == Asn1Type.UTCTime) {
            if (text.Length != 13 || !isZulu) {
                throw new InvalidDataException($"UTCTime must have the format {UTCFormat}Z.");
            }

            String century = text[0] < '5' ? "20" : "19";
            DateTime utcTime = parseDateTime(century + text.Substring(0, 12), GtFormat);
            isRfcTimeFormat = true;

            return DateTime.SpecifyKind(utcTime, DateTimeKind.Utc);
        }
        // GeneralizedTime
        if (text.IndexOf(',') >= 0) {
            throw new InvalidDataException("GeneralizedTime must not contain a comma as fraction delimiter.");
        }
        Int32 zoneIndex = text.IndexOf('+');
        if (zoneIndex < 0) {
            zoneIndex = text.IndexOf('-');
        }

        Int32 end = isZulu ? text.Length - 1 : text.Length;
        Int64 offsetTicks = 0;
        if (zoneIndex >= 0) {
            offsetTicks = parseOffset(text, zoneIndex);
            end = zoneIndex;
        }

        Int32 fractionIndex = text.IndexOf('.');
        Int32 wholeLength = fractionIndex >= 0 ? fractionIndex : end;
        String format = wholeLength switch {
            10 => "yyyyMMddHH",
            12 => "yyyyMMddHHmm",
            14 => GtFormat,
            _ => throw new InvalidDataException("GeneralizedTime must include a date and at least an hour.")
        };
        DateTime time = parseDateTime(text.Substring(0, wholeLength), format);
        if (fractionIndex >= 0) {
            Int64 unitTicks = wholeLength switch {
                10 => TimeSpan.TicksPerHour,
                12 => TimeSpan.TicksPerMinute,
                _ => TimeSpan.TicksPerSecond
            };
            time = time.AddTicks(parseFraction(text, fractionIndex + 1, end, unitTicks));
        }

        isRfcTimeFormat = isZulu && wholeLength == 14 && fractionIndex < 0;
        if (!isZulu && zoneIndex < 0) {
            return time;
        }

        Int64 utcTicks = time.Ticks - offsetTicks;
        if (utcTicks < DateTime.MinValue.Ticks || utcTicks > DateTime.MaxValue.Ticks) {
            throw new InvalidDataException("GeneralizedTime is outside the DateTime range after applying the UTC offset.");
        }

        return new DateTime(utcTicks, DateTimeKind.Utc);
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
    static DateTime parseDateTime(String text, String format) {
        if (!DateTime.TryParseExact(text, format, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime time)) {
            throw new InvalidDataException("ASN.1 time contains an invalid date or time.");
        }

        return time;
    }
    static Int64 parseOffset(String text, Int32 start) {
        Int32 length = text.Length - start;
        if (length is not (3 or 5)) {
            throw new InvalidDataException("GeneralizedTime offset must have the format +-HH or +-HHmm.");
        }

        Int32 hours = 10 * parseDigit(text[start + 1]) + parseDigit(text[start + 2]);
        Int32 minutes = length == 5 ? 10 * parseDigit(text[start + 3]) + parseDigit(text[start + 4]) : 0;
        if (hours > 23 || minutes > 59) {
            throw new InvalidDataException("GeneralizedTime contains an invalid UTC offset.");
        }

        Int64 ticks = hours * TimeSpan.TicksPerHour + minutes * TimeSpan.TicksPerMinute;
        return text[start] == '-' ? -ticks : ticks;
    }
    static Int64 parseFraction(String text, Int32 start, Int32 end, Int64 unitTicks) {
        if (start >= end) {
            throw new InvalidDataException("GeneralizedTime contains an empty or misplaced fraction.");
        }

        // Work from the least significant digit to truncate to ticks without rounding or overflow.
        Int64 ticks = 0;
        for (Int32 index = end - 1; index >= start; index--) {
            ticks = (parseDigit(text[index]) * unitTicks + ticks) / 10;
        }

        return ticks;
    }
    static Int32 parseDigit(Char character) {
        if (character is < '0' or > '9') {
            throw new InvalidDataException("GeneralizedTime contains a non-digit in its fraction or UTC offset.");
        }

        return character - '0';
    }

    #region Constants
    const String UTCFormat        = "yyMMddHHmmss";
    const String GtFormat         = "yyyyMMddHHmmss";
    #endregion
}
