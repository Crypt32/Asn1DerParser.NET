using System;
using System.IO;

namespace SysadminsLV.Asn1Parser;

/// <summary>
/// This class contains methods to convert Base64, Hex and Binary strings to byte array and vice versa.
/// </summary>
public static class AsnFormatter {
    /// <summary>
    /// Converts and formats byte array to a string. See <see cref="EncodingType"/> for encoding examples.
    /// </summary>
    /// <param name="rawData">Byte array to format.</param>
    /// <param name="encoding">Specifies the encoding for formatting. Default is <strong>HexRaw</strong></param>
    /// <param name="format">
    /// 	Specifies the encoding options. The default behavior is to use a carriage return/line feed
    /// 	(CR/LF) pair (0x0D/0x0A) to represent a new line.
    /// </param>
    /// <param name="forceUpperCase">
    /// Specifies whether the force hex octet representation in upper case. Default is lower case.
    /// <para>
    /// This parameter has effect only when hex encoding is selected in the <strong>encoding</strong> parameter:
    /// <strong>Hex</strong>, <strong>HexRaw</strong>, <strong>HexAddress</strong>, <strong>HexAscii</strong>
    /// and <strong>HexAsciiAddress</strong>. For other values, this parameter is silently ignored.
    /// </para>
    /// </param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="encoding"/> is not supported.</exception>
    /// <returns>Encoded and formatted string.</returns>
    /// <remarks>
    /// This method do not support the following encoding types:
    /// <list type="bullet">
    /// <item><description>Binary</description></item>
    /// <item><description>Base64Any</description></item>
    /// <item><description>StringAny</description></item>
    /// <item><description>HexAny</description></item>
    /// </list>
    /// </remarks>
    public static String BinaryToString(ReadOnlySpan<Byte> rawData, EncodingType encoding = EncodingType.HexRaw, EncodingFormat format = EncodingFormat.CRLF, Boolean forceUpperCase = false) {
        if (rawData.IsEmpty) {
            if (encoding is not (EncodingType.Base64 or EncodingType.Hex or EncodingType.HexAddress
                or EncodingType.HexAscii or EncodingType.HexAsciiAddress or EncodingType.HexRaw)
                && !PemHeader.ContainsEncoding(encoding)) {
                throw new ArgumentOutOfRangeException(nameof(encoding), encoding, "The encoding is not supported for formatting.");
            }
            return String.Empty;
        }
        if (encoding == EncodingType.Base64 || PemHeader.ContainsEncoding(encoding)) {
            return BinaryToBase64Formatter.ToBase64(rawData, encoding, format);
        }

        return encoding switch {
            EncodingType.Hex             => BinaryToHexFormatter.ToHex(rawData, format, forceUpperCase),
            EncodingType.HexAddress      => BinaryToHexFormatter.ToHexAddress(rawData, format, forceUpperCase),
            EncodingType.HexAscii        => BinaryToHexFormatter.ToHexAscii(rawData, format, forceUpperCase),
            EncodingType.HexAsciiAddress => BinaryToHexFormatter.ToHexAddressAndAscii(rawData, format, forceUpperCase),
            EncodingType.HexRaw          => BinaryToHexFormatter.ToHexRaw(rawData, format, forceUpperCase),
            _                            => throw new ArgumentOutOfRangeException(nameof(encoding), encoding, "The encoding is not supported for formatting.")
        };
    }
    /// <summary>
    /// Converts and formats current position af the <see cref="Asn1Reader"/> object.
    /// </summary>
    /// <param name="asn"><see cref="Asn1Reader"/> object in the desired state.</param>
    /// <param name="encoding">Specifies the encoding for formatting. Default is <strong>HexRaw</strong></param>
    /// <param name="format">
    ///		Specifies the encoding options. The default behavior is to use a carriage return/line feed
    ///		(CR/LF) pair (0x0D/0x0A) to represent a new line.
    /// </param>
    /// <param name="forceUpperCase">
    /// Specifies whether the force hex octet representation in upper case. Default is lower case.
    ///  <para>
    /// This parameter has effect only when hex encoding is selected in the <strong>encoding</strong> parameter:
    /// <strong>Hex</strong>, <strong>HexRaw</strong>, <strong>HexAddress</strong>, <strong>HexAscii</strong>
    /// and <strong>HexAsciiAddress</strong>. For other values, this parameter is silently ignored.
    ///  </para>
    ///  </param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="encoding"/> is not supported.</exception>
    /// <returns>Encoded and formatted string.</returns>
    /// <remarks>
    /// This method do not support the following encoding types:
    /// <list type="bullet">
    /// <item><description>Binary</description></item>
    /// <item><description>Base64Any</description></item>
    /// <item><description>StringAny</description></item>
    /// <item><description>HexAny</description></item>
    /// </list>
    /// </remarks>
    public static String BinaryToString(Asn1Reader asn, EncodingType encoding = EncodingType.HexRaw, EncodingFormat format = EncodingFormat.CRLF, Boolean forceUpperCase = false) {
        if (asn is null) {
            throw new ArgumentNullException(nameof(asn));
        }

        return BinaryToString(asn.GetTagRawDataAsMemory().Span, encoding, format, forceUpperCase);
    }
    /// <summary>
    /// Converts previously formatted string back to a byte array.
    /// </summary>
    /// <param name="input">Formatted string. Null, empty, or whitespace-only input returns an empty array.</param>
    /// <param name="encoding">Specifies the string encoding</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="encoding"/> is not supported.</exception>
    /// <exception cref="InvalidDataException">The string cannot be decoded.</exception>
    /// <returns>Original byte array.</returns>
    /// <remarks>
    ///     This method may not be fully compatible with
    ///     <see cref="BinaryToString(ReadOnlySpan{Byte}, EncodingType, EncodingFormat, Boolean)">BinaryToString</see>
    ///     method.
    /// <para>
    ///     If <strong>encoding</strong> parameter is set to <strong>Base64Header</strong>, the method will accept any PEM header
    ///     and footer.
    /// </para>
    /// </remarks>
    public static Byte[] StringToBinary(String? input, EncodingType encoding = EncodingType.Base64) {
        return stringToBinary(input.AsSpan(), encoding, input);
    }

    /// <inheritdoc cref="StringToBinary(String, EncodingType)"/>
    public static Byte[] StringToBinary(ReadOnlySpan<Char> input, EncodingType encoding = EncodingType.Base64) {
        return stringToBinary(input, encoding, null);
    }

    static Byte[] stringToBinary(ReadOnlySpan<Char> input, EncodingType encoding, String? originalInput) {
        if (input.TrimStart().IsEmpty) {
            if (!isSupportedInputEncoding(encoding)) {
                throw new ArgumentOutOfRangeException(nameof(encoding), encoding, "The encoding is not supported for decoding.");
            }
            return [];
        }

        Byte[]? rawData;
        if (PemHeader.ContainsEncoding(encoding)) {
            var pemHeader = PemHeader.GetHeader(encoding);
            rawData = Base64ToBinaryFormatter.FromBase64Header(input, pemHeader.Header);
        } else {
            rawData = encoding switch {
                EncodingType.Binary    => fromBinary(input),
                EncodingType.Base64    => Base64ToBinaryFormatter.FromBase64(input, originalInput),
                EncodingType.Base64Any => Base64ToBinaryFormatter.FromBase64Any(input, originalInput),
                EncodingType.StringAny => fromStringAny(input, originalInput),
                EncodingType.Hex             => HexToBinaryFormatter.FromHex(input),
                EncodingType.HexRaw          => HexToBinaryFormatter.FromHexRaw(input),
                EncodingType.HexAddress      => HexToBinaryFormatter.FromHexAddr(input),
                EncodingType.HexAscii        => HexToBinaryFormatter.FromHexAscii(input),
                EncodingType.HexAsciiAddress => HexToBinaryFormatter.FromHexAddrAscii(input),
                EncodingType.HexAny          => HexToBinaryFormatter.FromHexAny(input),
                _                 => throw new ArgumentOutOfRangeException(nameof(encoding), encoding, "The encoding is not supported for decoding.")
            };
        }

        if (rawData is null) {
            throw new InvalidDataException("The data is invalid.");
        }

        return rawData;
    }

    static Boolean isSupportedInputEncoding(EncodingType encoding) {
        return encoding is EncodingType.Binary or EncodingType.Base64 or EncodingType.Base64Any or EncodingType.StringAny
            or EncodingType.Hex or EncodingType.HexRaw or EncodingType.HexAddress or EncodingType.HexAscii
            or EncodingType.HexAsciiAddress or EncodingType.HexAny
            || PemHeader.ContainsEncoding(encoding);
    }
    /// <summary>
    /// Attempts to determine input string format.
    /// </summary>
    /// <param name="input">Formatted string to process.</param>
    /// <exception cref="ArgumentNullException"><paramref name="input"/> is null.</exception>
    /// <returns>
    /// Resolved input string format. If format cannot be determined, <string>Binary</string> type is returned.
    /// </returns>
    /// <remarks>
    ///     Method returns <strong>Base64Header</strong> when input string contains
    ///     a PEM block whose label is unknown or whose opening and closing labels differ.
    ///     If the input contains several PEM blocks, the first block with a valid Base64 body determines the format.
    /// </remarks>
    [Obsolete("Use TryInputEncoding() method instead.")]
    public static EncodingType TestInputString(String input) {
        if (input is null) {
            throw new ArgumentNullException(nameof(input));
        }

        TryInputEncoding(input.AsSpan(), EncodingType.StringAny, out InputEncodingFields fields);

        return fields.Encoding;
    }

    /// <summary>
    /// Attempts to determine the encoding of the provided input string based on the requested encoding type.
    /// </summary>
    /// <param name="input">The input string to analyze for encoding.</param>
    /// <param name="requestedEncoding">
    /// The encoding type that is requested. This determines the initial encoding to check against.
    /// </param>
    /// <param name="fields">The selected fragment and decoded size on success, or Binary with an empty fragment on failure.</param>
    /// <returns>
    /// <see langword="true"/> if the input matches the requested or resolved encoding; otherwise, <see langword="false"/>.
    /// </returns>
    /// <exception cref="InvalidDataException">Thrown when the input contains invalid data for the requested encoding.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when the requested encoding is not supported.</exception>
    public static Boolean TryInputEncoding(ReadOnlySpan<Char> input, EncodingType requestedEncoding, out InputEncodingFields fields) {
        if (input.TrimStart().IsEmpty) {
            if (!isSupportedInputEncoding(requestedEncoding)) {
                throw new ArgumentOutOfRangeException(nameof(requestedEncoding), requestedEncoding, "The requested encoding is not supported.");
            }
            throw new InvalidDataException("Input is empty or whitespace.");
        }

        EncodingType resolvedEncoding = requestedEncoding;
        Int32 binaryLength;
        Boolean status;
        switch (requestedEncoding) {
            case EncodingType.StringAny:
                if (tryProbeBase64(input, EncodingType.Base64Any, out fields)) {
                    return true;
                }
                status = tryProbeHexAny(input, out resolvedEncoding, out binaryLength);
                break;
            case EncodingType.Base64:
            case EncodingType.Base64Any:
                return tryProbeBase64(input, requestedEncoding, out fields);
            case EncodingType.HexAny:
                status = tryProbeHexAny(input, out resolvedEncoding, out binaryLength);
                break;
            case EncodingType.Hex:
                status = HexToBinaryFormatter.TryProbeHex(input, out binaryLength);
                break;
            case EncodingType.HexRaw:
                status = HexToBinaryFormatter.TryProbeHexRaw(input, out _, out binaryLength);
                break;
            case EncodingType.HexAddress:
                status = HexToBinaryFormatter.TryProbeHexAddr(input, out binaryLength);
                break;
            case EncodingType.HexAscii:
                status = HexToBinaryFormatter.TryProbeHexAscii(input, out binaryLength);
                break;
            case EncodingType.HexAsciiAddress:
                status = HexToBinaryFormatter.TryProbeHexAddrAscii(input, out binaryLength);
                break;
            case EncodingType.Binary:
                status = true;
                foreach (Char c in input) {
                    if (c > Byte.MaxValue) {
                        status = false;
                        break;
                    }
                }
                binaryLength = input.Length;
                break;
            default:
                if (!PemHeader.ContainsEncoding(requestedEncoding)) {
                    throw new ArgumentOutOfRangeException(nameof(requestedEncoding), requestedEncoding, "The requested encoding is not supported.");
                }
                return tryProbeBase64(input, requestedEncoding, out fields);
        }

        if (!status) {
            fields = new InputEncodingFields(EncodingType.Binary, 0, 0, 0);

            return false;
        }
        ReadOnlySpan<Char> fragment = resolvedEncoding == EncodingType.Binary ? input : input.TrimStart();
        Int32 offset = input.Length - fragment.Length;
        switch (resolvedEncoding) {
            case EncodingType.Hex:
                fragment = HexToBinaryFormatter.TrimHexDelimiters(fragment.TrimEnd(), out Int32 leadingDelimiters);
                offset += leadingDelimiters;
                break;
            case EncodingType.HexRaw:
            case EncodingType.HexAddress:
                fragment = fragment.TrimEnd();
                break;
        }
        fields = new InputEncodingFields(resolvedEncoding, binaryLength, offset, fragment.Length);

        return true;
    }

    static Boolean tryProbeBase64(ReadOnlySpan<Char> input, EncodingType requestedEncoding, out InputEncodingFields fields) {
        if (!Base64ToBinaryFormatter.TryProbeBase64(input, requestedEncoding, out Boolean hasHeaders, out ReadOnlySpan<Char> label,
                out Int32 binaryLength, out Int32 offset, out Int32 length)) {
            fields = new InputEncodingFields(EncodingType.Binary, 0, 0, 0);

            return false;
        }
        EncodingType resolvedEncoding = requestedEncoding is EncodingType.Base64Any or EncodingType.Base64Header
            ? hasHeaders ? PemHeader.GetEncoding(label) : EncodingType.Base64
            : requestedEncoding;
        fields = new InputEncodingFields(resolvedEncoding, binaryLength, offset, length);

        return true;
    }

    static Boolean tryProbeHexAny(ReadOnlySpan<Char> input, out EncodingType encoding, out Int32 binaryLength) {
        if (HexToBinaryFormatter.TryProbeHexAddr(input, out binaryLength)) {
            encoding = EncodingType.HexAddress;

            return true;
        }
        if (HexToBinaryFormatter.TryProbeHexAddrAscii(input, out binaryLength)) {
            encoding = EncodingType.HexAsciiAddress;

            return true;
        }
        if (!HexToBinaryFormatter.HasAddressPrefix(input.TrimStart())) {
            if (HexToBinaryFormatter.TryProbeHex(input, out binaryLength)) {
                encoding = EncodingType.Hex;

                return true;
            }
            if (HexToBinaryFormatter.TryProbeHexRaw(input, out _, out binaryLength)) {
                encoding = EncodingType.HexRaw;

                return true;
            }
            if (HexToBinaryFormatter.TryProbeHexAscii(input, out binaryLength)) {
                encoding = EncodingType.HexAscii;

                return true;
            }
        }
        encoding = EncodingType.Binary;
        binaryLength = 0;

        return false;
    }


    /// <summary>
    /// Attempts to convert input string into a 8bit byte array. This method converts each character of input
    /// string to its 8bit numerical representation.
    /// </summary>
    /// <param name="input">String to convert.</param>
    /// <returns>Decoded byte array. This method returns <c>null</c> if input string contains non-8bit characters.</returns>
    static Byte[]? fromBinary(ReadOnlySpan<Char> input) {
        Byte[] rawBytes = new Byte[input.Length];
        for (Int32 i = 0; i < input.Length; i++) {
            try {
                rawBytes[i] = (Byte)input[i];
            } catch { return null; }
        }
        return rawBytes;
    }

    static Byte[]? fromStringAny(ReadOnlySpan<Char> input, String? originalInput) {
        if (input.Contains("-----BEGIN ", StringComparison.Ordinal)) {
            return Base64ToBinaryFormatter.FromBase64Header(input, String.Empty, true);
        }

        return Base64ToBinaryFormatter.FromBase64(input, originalInput) ?? fromBinary(input);
    }
}
