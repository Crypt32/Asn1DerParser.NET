using System;
using System.Globalization;
using SysadminsLV.Asn1Parser.Utils;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents base class for UTCTime and GeneralizedTime ASN.1 types
/// </summary>
public abstract class Asn1DateTime : Asn1Universal {
    /// <summary>
    /// Initializes a new instance of <strong>Asn1DateTime</strong> class.
    /// </summary>
    protected Asn1DateTime(Asn1Type type) : base(type) {
        if (type is not (Asn1Type.UTCTime or Asn1Type.GeneralizedTime)) {
            throw new ArgumentException("Invalid ASN type. Must be either, UTCTime or GeneralizedTime.");
        }
    }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1DateTime</strong> class from an existing
    /// <see cref="Asn1Reader"/> object.
    /// </summary>
    /// <param name="asn"><see cref="Asn1Reader"/> object in the position that represents ASN.1 date/time object.</param>
    /// <param name="type">Optional expected ASN.1 type.</param>
    protected Asn1DateTime(Asn1Reader asn, Asn1Type type) : base(asn, type) {
        if (type is not (Asn1Type.UTCTime or Asn1Type.GeneralizedTime)) {
            throw new ArgumentException("Invalid ASN type. Must be either, UTCTime or GeneralizedTime.");
        }
        DateTime time = DateTimeUtils.Decode(asn, type, out Boolean isRfcTimeFormat);
        IsRfc5280Compliant = isRfcTimeFormat && matchesRfcTimeTag(type, time.Year);
        Value = time.Kind == DateTimeKind.Utc ? time.ToLocalTime() : DateTime.SpecifyKind(time, DateTimeKind.Local);
    }
    protected Asn1DateTime(Asn1Type type, DateTime time, TimeZoneInfo? zone = null) : this(type) {
        DateTime utc = DateTimeUtils.CoerceDateTimeFromTimeZone(time, zone);
        Value = utc.ToLocalTime();
        Boolean utcTime = type == Asn1Type.UTCTime;
        Initialize(Asn1Utils.EncodeAsReader(DateTimeUtils.Encode(utc, utcTime), type));
        IsRfc5280Compliant = matchesRfcTimeTag(type, utc.Year);
    }

    /// <summary>
    /// Gets the optional time zone information for the current object. Local time zone is assumed if value is null.
    /// </summary>
    [Obsolete("ZoneInfo is obsolete and is always null. Use Value property which is adjusted to local time zone.", true)]
    public TimeZoneInfo? ZoneInfo { get; protected set; }
    /// <summary>
    /// Gets the date/time value as <see cref="DateTimeKind.Local"/>.
    /// Decoded GeneralizedTime without a zone is interpreted as local wall-clock time.
    /// </summary>
    public DateTime Value { get; }

    /// <summary>
    /// Gets the value that indicates whether this timestamp meets the RFC 5280 certificate validity time requirements.
    /// </summary>
    /// <remarks>
    /// The encoded time must use UTC with a literal <c>Z</c> suffix, include seconds, and omit
    /// fractional seconds. UTC years 1950 through 2049 require UTCTime. Other years require GeneralizedTime.
    /// </remarks>
    public Boolean IsRfc5280Compliant { get; }

    static Boolean matchesRfcTimeTag(Asn1Type type, Int32 utcYear) {
        return type == (utcYear is >= 1950 and < 2050 ? Asn1Type.UTCTime : Asn1Type.GeneralizedTime);
    }

    /// <summary>
    /// Gets decoded date/time string value.
    /// </summary>
    /// <returns>Decoded date/time string value.</returns>
    public override String GetDisplayValue() {
        return Value.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Encodes a date and time using the certificate validity time rules of
    /// <see href="https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5">RFC 5280</see>.
    /// </summary>
    /// <param name="time">The date and time to encode.</param>
    /// <param name="zone">
    /// The time zone of an unspecified input. The system local zone is used when this argument is null.
    /// </param>
    /// <returns>ASN.1 type object.</returns>
    /// <remarks>
    /// UTC years 1950 through 2049 use <see cref="Asn1UtcTime"/>.
    /// Other years use <see cref="Asn1GeneralizedTime"/>.
    /// </remarks>
    /// <seealso cref="Asn1UtcTime"/>
    /// <seealso cref="Asn1GeneralizedTime"/>
    public static Asn1DateTime CreateRfcDateTime(DateTime time, TimeZoneInfo? zone = null) {
        DateTime utc = DateTimeUtils.CoerceDateTimeFromTimeZone(time, zone);
        return matchesRfcTimeTag(Asn1Type.UTCTime, utc.Year)
            ? new Asn1UtcTime(utc)
            : new Asn1GeneralizedTime(utc);
    }
    /// <summary>
    /// Gets an ASN.1 date/time instance from current position in ASN.1 reader.
    /// </summary>
    /// <param name="reader">ASN.1 reader that points to either, UTC time or generalized time.</param>
    /// <returns>An instance of <see cref="Asn1UtcTime"/> or <see cref="Asn1GeneralizedTime"/>.</returns>
    /// <exception cref="Asn1InvalidTagException">
    ///     ASN.1 reader points to non-date/time field.
    /// </exception>
    /// <exception cref="ArgumentNullException"><paramref name="reader"/> is null.</exception>
    public static Asn1DateTime DecodeAnyDateTime(Asn1Reader reader) {
        if (reader is null) {
            throw new ArgumentNullException(nameof(reader));
        }

        return reader.Tag switch {
            (Byte)Asn1Type.UTCTime         => new Asn1UtcTime(reader),
            (Byte)Asn1Type.GeneralizedTime => new Asn1GeneralizedTime(reader),
            _                              => throw new Asn1InvalidTagException(reader.GetAbsoluteOffset(), "Specified data is not valid ASN.1 date/time type.")
        };
    }
}
