using System;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 <strong>GeneralizedTime</strong> data type.
/// </summary>
public sealed class Asn1GeneralizedTime : Asn1DateTime {
    const Asn1Type TYPE = Asn1Type.GeneralizedTime;

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1GeneralizedTime</strong> class from a date time object
    /// to encode.
    /// </summary>
    /// <param name="time">A <see cref="DateTime"/> object in local time zone.</param>
    public Asn1GeneralizedTime(DateTime time) : this(time, TimeZoneInfo.Local) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1GeneralizedTime</strong> class from a date time object
    /// to encode and time zone information for unspecified time zone.
    /// </summary>
    /// <param name="time">
    ///     A <see cref="DateTime"/> object in destination time zone if zone information is provided.
    ///     Local time zone is assumed if zone information is not provided (null).
    /// </param>
    /// <param name="zone">
    /// A <see cref="TimeZoneInfo"/> object that represents time zone information. This parameter is used only when
    /// <strong>time</strong> parameter has unspecified time zone. If <strong>time</strong> parameter has local or
    /// UTC time zone, this parameter is ignored.
    /// </param>
    public Asn1GeneralizedTime(DateTime time, TimeZoneInfo zone) : base(TYPE, time, zone) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1GeneralizedTime</strong> class from an existing
    /// <see cref="Asn1Reader"/> object.
    /// </summary>
    /// <param name="asn"><see cref="Asn1Reader"/> object in the position that represents Generalized Time.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// The current state of <strong>ASN1</strong> object is not Generalized Time.
    /// </exception>
    public Asn1GeneralizedTime(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1GeneralizedTime</strong> class from a memory buffer that
    /// represents encoded GeneralizedTime.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// The current state of <strong>ASN1</strong> object is not Generalized Time.
    /// </exception>
    public Asn1GeneralizedTime(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
}
