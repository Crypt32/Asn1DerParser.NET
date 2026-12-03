using System;
using System.Collections.Generic;
using System.Numerics;
using System.Text;
using SysadminsLV.Asn1Parser.Utils;

namespace SysadminsLV.Asn1Parser.Universal;
/// <summary>
/// Represents ASN.1 RELATIVE-OID type.
/// </summary>
public class Asn1RelativeOid : Asn1Universal {
    const Asn1Type TYPE = Asn1Type.RELATIVE_OID;

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1RelativeOid</strong> class from an existing
    /// <see cref="Asn1Reader"/> class instance.
    /// </summary>
    /// <param name="asn"><see cref="Asn1Reader"/> object in the position that represents relative object identifier.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// The current state of <strong>ASN1</strong> object is not relative object identifier.
    /// </exception>
    public Asn1RelativeOid(Asn1Reader asn) : base(asn, TYPE) {
        Value = decode(asn);
    }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1RelativeOid</strong> class from a memory buffer
    /// that represents encoded relative object identifier.
    /// </summary>
    /// <param name="rawData">Memory buffer that represents encoded relative object identifier.</param>
    public Asn1RelativeOid(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1RelativeOid</strong> class from a string
    /// that represents relative object identifier value.
    /// </summary>
    /// <param name="relativeOid">
    ///     String that represents relative object identifier value. This parameter accepts relative OIDs with or without
    ///     leading dot, e.g. '5', '.5', '5.10', '.5.10'.
    /// </param>
    /// <exception cref="ArgumentNullException"><strong>relativeOid</strong> parameter is null.</exception>
    /// <exception cref="ArgumentException">The string contains an invalid relative OID arc.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The trimmed string exceeds 8096 characters.</exception>
    public Asn1RelativeOid(String relativeOid) : base(TYPE) {
        if (relativeOid is null) {
            throw new ArgumentNullException(nameof(relativeOid));
        }
        m_encode(relativeOid);
        if (relativeOid.StartsWith(".")) {
            Value = relativeOid;
        } else {
            Value = "." + relativeOid;
        }
    }

    /// <summary>
    /// Gets relative OID value string with leading dot (e.g. '.1', '.1.3').
    /// </summary>
    public String Value { get; private set; }

    void m_encode(String relativeOid) {
        if (String.IsNullOrWhiteSpace(relativeOid)) {
            Initialize(new Asn1Reader(new Byte[] { Tag, 0 }.AsMemory()));
            Value = String.Empty;
            return;
        }
        String trimmed = relativeOid.Trim();
        if (trimmed.Length > 8096) {
            throw new ArgumentOutOfRangeException(nameof(relativeOid), "The trimmed relative OID exceeds 8096 characters.");
        }
        var rawOid = new List<Byte>();
        foreach (String token in trimmed.Split(['.'], StringSplitOptions.RemoveEmptyEntries)) {
            if (!BigInteger.TryParse(token, out BigInteger arc) || arc.Sign < 0) {
                throw new ArgumentException("Relative OID arcs must be non-negative integers.", nameof(relativeOid));
            }
            rawOid.AddRange(OidUtils.EncodeOidArc(arc));
        }
        Initialize(Asn1Utils.EncodeAsReader(rawOid.ToArray().AsSpan(), TYPE));
    }
    static String decode(Asn1Reader asn) {
        var SB = new StringBuilder();
        ReadOnlySpan<Byte> payload = asn.GetPayloadAsMemory().Span;
        Int32 offset = 0;
        while (offset < payload.Length) {
            BigInteger value = OidUtils.DecodeOidArc(payload, ref offset);

            SB.Append("." + value);
        }
        return SB.ToString();
    }

    /// <inheritdoc />
    public override String GetDisplayValue() {
        return Value;
    }
}
