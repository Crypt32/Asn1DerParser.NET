using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using SysadminsLV.Asn1Parser.Universal;

namespace SysadminsLV.Asn1Parser;

/// <summary>
/// Represents ASN.1 Distinguished Encoding Rules (DER) binary builder.
/// </summary>
public class Asn1Builder {
    readonly List<ReadOnlyMemory<Byte>> _rawData;

    Asn1Builder() {
        _rawData = [];
    }

    Asn1Builder(Asn1Builder builder) {
        _rawData = [..builder._rawData];
    }

    /// <summary>
    ///     Adds ASN.1 Boolean value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddBoolean(Boolean value) {
        _rawData.Add(new Asn1Boolean(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 Integer value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddInteger(BigInteger value) {
        _rawData.Add(new Asn1Integer(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 BIT_STRING value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <param name="unusedBits">
    ///     Unused bits in bit string. This value must fall in range between 0 and 7.
    /// </param>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddBitString(ReadOnlySpan<Byte> value, Byte unusedBits) {
        _rawData.Add(new Asn1BitString(value, unusedBits).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 BIT_STRING value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <param name="calculateUnusedBits">
    ///     Indicates whether unused bits should be calculated. If set to <strong>false</strong>, unused bits value is set to zero.
    /// </param>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddBitString(ReadOnlySpan<Byte> value, Boolean calculateUnusedBits = false) {
        _rawData.Add(new Asn1BitString(value, calculateUnusedBits).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 OCTET_STRING value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddOctetString(ReadOnlyMemory<Byte> value) {
        _rawData.Add(new Asn1OctetString(value, false).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 NULL value.
    /// </summary>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddNull() {
        _rawData.Add(new Asn1Null().GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 OBJECT_IDENTIFIER value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddObjectIdentifier(Oid value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(new Asn1ObjectIdentifier(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 RELATIVE-OID value.
    /// </summary>
    /// <param name="value">
    ///     Relative OID value with or without leading dot. For example, '5', '.5', '5.10', '.5.10' are valid values.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <exception cref="FormatException">Specified value doesn't represent valid decimal-dot format.</exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddRelativeOid(String value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(new Asn1RelativeOid(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 ENUMERATED value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddEnumerated(UInt64 value) {
        _rawData.Add(new Asn1Enumerated(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 UTF8String value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddUTF8String(String value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(new Asn1UTF8String(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 SEQUENCE value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    /// <remarks>
    ///     In the current implementation, SEQUENCE is encoded using constructed form only.
    /// </remarks>
    public Asn1Builder AddSequence(ReadOnlySpan<Byte> value) {
        _rawData.Add(Asn1Utils.Encode(value, 0x30));

        return this;
    }
    /// <summary>
    ///     Adds ASN.1 SET value with proper DER canonical sorting.
    /// </summary>
    /// <param name="value">
    ///     Value to encode. This should be the concatenated raw content (without SET tag/length wrapper).
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    /// <remarks>
    ///     In the current implementation, SET is encoded using constructed form only.
    ///     According to DER (X.690), SET and SET OF elements are sorted in ascending order
    ///     by their complete encoded representation (lexicographic ordering of DER encodings).
    /// </remarks>
    public Asn1Builder AddSet(ReadOnlySpan<Byte> value) {
        ReadOnlyMemory<Byte> sortedElements = sortSetElements(new ReadOnlyMemory<Byte>(value.ToArray()));
        _rawData.Add(Asn1Utils.Encode(sortedElements.Span, 0x31));

        return this;
    }
    /// <summary>
    ///     Adds ASN.1 NumericString value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddNumericString(String value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(new Asn1NumericString(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 PrintableString value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddPrintableString(String value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(new Asn1PrintableString(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds an ASN.1 TeletexString (T61String) value using the selected encoding mode.
    /// </summary>
    /// <param name="value">Value to encode.</param>
    /// <param name="strict">
    ///     <see langword="true"/> uses the initial ISO-IR 102 graphic set, SPACE, and DELETE.
    ///     <see langword="false"/> (the default) uses UTF-8 for .NET compatibility.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="value"/> is null.</exception>
    /// <exception cref="InvalidDataException">
    ///     Strict mode was selected and <paramref name="value"/> contains a character outside the supported repertoire.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddTeletexString(String value, Boolean strict = false) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        Asn1TeletexString encoded = strict
            ? Asn1TeletexString.EncodeStrict(value)
            : new Asn1TeletexString(value);
        _rawData.Add(encoded.GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 VideotexString value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddVideotexString(String value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(Asn1Utils.Encode(Encoding.ASCII.GetBytes(value).AsSpan(), Asn1Type.VideotexString));
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 IA5String value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddIA5String(String value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(new Asn1IA5String(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 UTC_TIME value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddUtcTime(DateTime value) {
        _rawData.Add(new Asn1UtcTime(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 GeneralizedTime value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddGeneralizedTime(DateTime value) {
        _rawData.Add(new Asn1GeneralizedTime(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds date time value using <see href="https://tools.ietf.org/html/rfc5280#section-4.1.2.5">RFC 5280 §4.1.2.5</see> encoding type.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <returns>Current instance with added value.</returns>
    /// <remarks>
    ///     Dates prior to 2050 year are encoded using <strong>UTC Time</strong> and dates beginning with 2050 year are encoded using
    ///     <strong>Generalized Time</strong>.
    /// </remarks>
    public Asn1Builder AddRfcDateTime(DateTime value) {
        _rawData.Add(value.Year < 2050
            ? new Asn1UtcTime(value).GetRawDataAsMemory()
            : new Asn1GeneralizedTime(value).GetRawDataAsMemory());

        return this;
    }
    /// <summary>
    ///     Adds ASN.1 VisibleString value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddVisibleString(String value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(new Asn1VisibleString(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 UniversalString value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddUniversalString(String value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(new Asn1UniversalString(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds ASN.1 BMP_STRING value.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddBMPString(String value) {
        if (value is null) {
            throw new ArgumentNullException(nameof(value));
        }
        _rawData.Add(new Asn1BMPString(value).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    ///     Adds arbitrary ASN.1-encoded data.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddDerData(ReadOnlySpan<Byte> value) {
        var asn = new Asn1Reader(value.ToArray());
        asn.BuildOffsetMap();
        _rawData.Add(asn.GetRawDataAsMemory());
        
        return this;
    }
    /// <summary>
    ///     Adds pure raw data (untagged) that is then encoded using specified tag.
    /// </summary>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <param name="outerTag">
    ///     Tag number to encode the data with.
    /// </param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>value</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddDerData(ReadOnlyMemory<Byte> value, Byte outerTag) {
        _rawData.Add(Asn1Utils.Encode(value.Span, outerTag));

        return this;
    }
    /// <summary>
    /// Adds implicitly tagged type. Implicit (IMPLICIT OPTIONAL, CHOICE) must derive from primitive types and cannot be constructed.
    /// </summary>
    /// <param name="implicitTag">
    ///     Implicit tag number. This number equals to tag number in square brackets in ASN module definition of IMPLICIT or CHOICE members.
    /// </param>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <param name="mustEncode">
    ///     Specifies if data in <strong>value</strong> parameter must be encoded or not. See Remarks for more details.
    /// </param>
    /// <exception cref="InvalidDataException">
    ///     <strong>value</strong> is not encoded.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    /// <remarks>
    ///     If <strong>mustEncode</strong> parameter is set to <strong>true</strong>, then data in <strong>value</strong>
    ///     parameter is untagged and this method will encode value with specified tag. If <strong>mustEncode</strong>
    ///     parameter is set to <strong>false</strong>, then data in <strong>value</strong> parameter is considered
    ///     encoded method will perform tag replacement. Caller must have knowledge in advance if value is tagged or
    ///     not. If <strong>mustEncode</strong> parameter is set to <strong>false</strong> and value passed in
    ///     <strong>value</strong> parameter is untagged, an exception will be thrown.
    /// </remarks>
    public Asn1Builder AddImplicit(Byte implicitTag, ReadOnlySpan<Byte> value, Boolean mustEncode) {
        if (mustEncode) {
            _rawData.Add(Asn1Utils.Encode(value, (Byte)(0x80 + implicitTag)));
        } else {
            if (value.Length < 2) {
                throw new InvalidDataException();
            }
            Byte[] buff = value.ToArray();
            var asn = new Asn1Reader(buff);
            asn.BuildOffsetMap();
            buff[0] = (Byte)(0x80 + implicitTag);
            _rawData.Add(buff);
        }
        return this;
    }
    /// <summary>
    /// Adds explicitly tagged type. Explicit (EXPLICIT OPTIONAL) must have at least one primitive or constructed nested type.
    /// </summary>
    /// <param name="explicitTag">
    ///     Explicit tag number. This number equals to tag number in square brackets in ASN module definition of EXPLICIT.
    /// </param>
    /// <param name="value">
    ///     Value to encode.
    /// </param>
    /// <param name="mustEncode">
    ///     Specifies if data in <strong>value</strong> parameter must be encoded or not. See Remarks for more details.
    /// </param>
    /// <exception cref="InvalidDataException">
    ///     <strong>value</strong> is not encoded.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    /// <remarks>
    ///     If <strong>mustEncode</strong> parameter is set to <strong>true</strong>, then data in <strong>value</strong> parameter
    ///     is untagged. If <strong>mustEncode</strong> parameter is set to <strong>false</strong>, then data in <strong>value</strong>
    ///     parameter is explicitly tagged and only tag name change is necessary. Caller must have knowledge in advance if value is tagged or not.
    ///     If <strong>mustEncode</strong> parameter is set to <strong>false</strong> and value passed in <strong>value</strong> parameter
    ///     is untagged, invalid type will be produced.
    /// </remarks>
    public Asn1Builder AddExplicit(Byte explicitTag, ReadOnlySpan<Byte> value, Boolean mustEncode) {
        if (mustEncode) {
            _rawData.Add(Asn1Utils.Encode(value, (Byte)(0xa0 + explicitTag)));
        } else {
            Byte[] buff = value.ToArray();
            var asn = new Asn1Reader(buff);
            asn.BuildOffsetMap();
            buff[0] = (Byte)(0xa0 + explicitTag);
            _rawData.Add(buff);
        }
        return this;
    }
    /// <summary>
    /// Adds constructed bit string.
    /// </summary>
    /// <param name="selector">Lambda expression to fill nested content.</param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>selector</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    /// <remarks>
    ///     In the current implementation, constructed BIT_STRING is encoded using primitive form.
    /// </remarks>
    public Asn1Builder AddBitString(Func<Asn1Builder, Asn1Builder> selector) {
        if (selector is null) {
            throw new ArgumentNullException(nameof(selector));
        }
        Asn1Builder b = selector(new Asn1Builder());
        _rawData.Add(new Asn1BitString(b.GetRawDataAsMemory().Span, 0).GetRawDataAsMemory());
        return this;
    }
    /// <summary>
    /// Adds constructed octet string.
    /// </summary>
    /// <param name="selector">Lambda expression to fill nested content.</param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>selector</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    /// <remarks>
    ///     In the current implementation, constructed OCTET_STRING is encoded using primitive form.
    /// </remarks>
    public Asn1Builder AddOctetString(Func<Asn1Builder, Asn1Builder> selector) {
        if (selector is null) {
            throw new ArgumentNullException(nameof(selector));
        }
        Asn1Builder b = selector(new Asn1Builder());
        _rawData.Add(Asn1Utils.Encode(b.GetRawDataAsMemory().Span, (Byte)Asn1Type.OCTET_STRING));
        return this;
    }
    /// <summary>
    /// Adds constructed SEQUENCE.
    /// </summary>
    /// <param name="selector">Lambda expression to fill nested content.</param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>selector</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddSequence(Func<Asn1Builder, Asn1Builder> selector) {
        if (selector is null) {
            throw new ArgumentNullException(nameof(selector));
        }
        Asn1Builder b = selector(new Asn1Builder());
        _rawData.Add(Asn1Utils.Encode(b.GetRawDataAsMemory().Span, 0x30));
        return this;
    }
    /// <summary>
    /// Adds constructed SET with proper DER canonical sorting.
    /// </summary>
    /// <param name="selector">Lambda expression to fill nested content.</param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>selector</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    /// <remarks>
    ///     According to DER (X.690), SET and SET OF elements are sorted in ascending order
    ///     by their complete encoded representation (lexicographic ordering of DER encodings).
    /// </remarks>
    public Asn1Builder AddSet(Func<Asn1Builder, Asn1Builder> selector) {
        if (selector is null) {
            throw new ArgumentNullException(nameof(selector));
        }
        Asn1Builder b = selector(new Asn1Builder());
        ReadOnlyMemory<Byte> sortedElements = sortSetElements(b.GetRawDataAsMemory());
        _rawData.Add(Asn1Utils.Encode(sortedElements.Span, 0x31));
        return this;
    }
    /// <summary>
    /// Adds explicitly tagged type. Explicit (EXPLICIT OPTIONAL) must have at least one primitive or constructed nested type.
    /// </summary>
    /// <param name="explicitTag">
    ///     Explicit tag number. This number equals to tag number in square brackets in ASN module definition of EXPLICIT.
    /// </param>
    /// <param name="selector">Lambda expression to fill nested content.</param>
    /// <exception cref="ArgumentNullException">
    ///     <strong>selector</strong> parameter is null.
    /// </exception>
    /// <returns>Current instance with added value.</returns>
    public Asn1Builder AddExplicit(Byte explicitTag, Func<Asn1Builder, Asn1Builder> selector) {
        if (selector is null) {
            throw new ArgumentNullException(nameof(selector));
        }
        Asn1Builder b = selector(new Asn1Builder());
        _rawData.Add(Asn1Utils.Encode(b.GetRawDataAsMemory().Span, (Byte)(0xa0 + explicitTag)));
        return this;
    }

    /// <summary>
    ///     Gets ASN.1-encoded byte array that represents current state of builder wrapped using outer ASN.1 type and returns new
    ///     builder instance that contains current builder state.
    /// </summary>
    /// <param name="outerTag">
    ///     Outer type to wrap current state of builder. Outer type must not by the type that is used in primitive form only.
    ///     Default outer type is constructed SEQUENCE (0x30 or decimal 48).
    /// </param>
    /// <returns>
    ///     A new instance of ASN.1 DER builder that contains the state of the current instance.
    /// </returns>
    public Asn1Builder Encode(Byte outerTag = 0x30) {
        Byte[] encoded = GetEncoded(outerTag);
        _rawData.Clear();
        _rawData.Add(encoded);
        return new Asn1Builder(this);
    }

    Byte[] getEncoded(Byte outerTag, Boolean includeHeader) {
        // we do all this complexity to allocate only one buffer of exact required size
        // and avoid dynamic List<T> resize overhead
        Int32 payloadLength = 0;
        foreach (ReadOnlyMemory<Byte> chunk in _rawData) {
            payloadLength += chunk.Length;
        }
        Int32 headerLength = 0;
        Byte[]? header = null;
        if (includeHeader) {
            header = Asn1Utils.GetLengthBytes(payloadLength);
            headerLength = header.Length + 1;
        }
        Byte[] memory = new Byte[headerLength + payloadLength];
        Int32 i = 0;
        if (includeHeader) {
            memory[0] = outerTag;
            for (; i < header!.Length; i++) {
                memory[i + 1] = header[i];
            }
            i++;
        }

        foreach (ReadOnlyMemory<Byte> chunk in _rawData) {
            foreach (Byte b in chunk.Span) {
                memory[i] = b;
                i++;
            }
        }

        return memory;
    }
    /// <summary>
    ///     Gets ASN.1-encoded byte array that represents current state of builder wrapped using outer ASN.1 type.
    /// </summary>
    /// <param name="outerTag">
    ///     Outer type to wrap current state of builder. Outer type must not by the type that is used in primitive form only.
    ///     Default outer tag is constructed SEQUENCE (0x30 or decimal 48).
    /// </param>
    /// <returns>
    ///     ASN.1-encoded byte array.
    /// </returns>
    public Byte[] GetEncoded(Byte outerTag = 0x30) {
        return getEncoded(outerTag, true);
    }
    /// <summary>
    ///     Gets ASN.1-encoded memory that represents current state of builder wrapped using outer ASN.1 type.
    /// </summary>
    /// <param name="outerTag">
    ///     Outer type to wrap current state of builder. Outer type must not be the type that is used in primitive form only.
    ///     Default outer tag is constructed SEQUENCE (0x30 or decimal 48).
    /// </param>
    /// <returns>
    ///     ASN.1-encoded memory.
    /// </returns>
    public ReadOnlyMemory<Byte> GetEncodedAsMemory(Byte outerTag = 0x30) {
        return getEncoded(outerTag, true);
    }
    /// <summary>
    /// Gets an unencoded raw data of the current state of the builder.
    /// </summary>
    /// <returns>
    /// Raw data.
    /// </returns>
    public Byte[] GetRawData() {
        return getEncoded(0, false);
    }
    /// <summary>
    /// Gets an unencoded raw data of the current state of the builder.
    /// </summary>
    /// <returns>
    /// Raw data.
    /// </returns>
    public ReadOnlyMemory<Byte> GetRawDataAsMemory() {
        return getEncoded(0, false);
    }

    // Helper method to sort SET elements according to DER canonical ordering
    static ReadOnlyMemory<Byte> sortSetElements(ReadOnlyMemory<Byte> rawElements) {
        if (rawElements.Length == 0) {
            return rawElements;
        }

        // rawElements is unencoded content (concatenated children without TL wrapper)
        // Temporarily wrap in SEQUENCE to parse individual elements
        ReadOnlyMemory<Byte> tempSequence = Asn1Utils.Encode(rawElements.Span, 0x30);

        var elements = new List<ReadOnlyMemory<Byte>>();
        var reader = new Asn1Reader(tempSequence);

        if (!reader.IsConstructed || reader.GetNestedNodeCount() == 0) {
            // No children to sort
            return rawElements;
        }

        // Move into the SEQUENCE to access its children
        if (!reader.MoveNext()) {
            return rawElements;
        }

        // Collect all immediate child elements using MoveNextSibling
        elements.Add(reader.GetTagRawDataAsMemory());
        while (reader.MoveNextSibling()) {
            elements.Add(reader.GetTagRawDataAsMemory());
        }

        // Sort elements lexicographically by their DER encoding
        elements.Sort((a, b) => {
            Int32 minLength = Math.Min(a.Length, b.Length);
            ReadOnlySpan<Byte> spanA = a.Span;
            ReadOnlySpan<Byte> spanB = b.Span;

            for (Int32 i = 0; i < minLength; i++) {
                Int32 cmp = spanA[i].CompareTo(spanB[i]);
                if (cmp != 0) {
                    return cmp;
                }
            }
            // If all bytes are equal up to minLength, shorter comes first
            return a.Length.CompareTo(b.Length);
        });

        // Concatenate sorted elements
        Int32 totalLength = elements.Sum(element => element.Length);

        Byte[] result = new Byte[totalLength];
        Int32 offset = 0;
        foreach (ReadOnlyMemory<Byte> element in elements) {
            element.Span.CopyTo(result.AsSpan(offset));
            offset += element.Length;
        }

        return result;
    }

    /// <summary>
    /// Creates a default instance of <strong>Asn1Builder</strong> class.
    /// </summary>
    /// <returns>ASN.1 Builder.</returns>
    public static Asn1Builder Create() {
        return new Asn1Builder();
    }
    /// <summary>
    /// Creates a default instance of <strong>Asn1Builder</strong> class from existing ASN.1-encoded data.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded data to initialize the builder from.</param>
    /// <returns>ASN.1 Builder.</returns>
    public static Asn1Builder Create(ReadOnlySpan<Byte> rawData) {
        var builder = new Asn1Builder();
        builder._rawData.Add(new ReadOnlyMemory<Byte>(rawData.ToArray()));

        return builder;
    }
}
