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
    /// <exception cref="ArgumentException">An invalid encoding type was specified.</exception>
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
            _                            => throw new ArgumentException("Specified encoding is invalid.")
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
    /// <exception cref="ArgumentException">An invalid encoding type was specified.</exception>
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
    /// <exception cref="ArgumentException">And invalid encoding is specified.</exception>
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
        if (String.IsNullOrWhiteSpace(input)) {
            return [];
        }

        Byte[]? rawData;
        if (PemHeader.ContainsEncoding(encoding)) {
            var pemHeader = PemHeader.GetHeader(encoding);
            rawData = Base64ToBinaryFormatter.FromBase64Header(input, pemHeader.Header);
        } else {
            rawData = encoding switch {
                EncodingType.Binary    => fromBinary(input),
                EncodingType.Base64    => Base64ToBinaryFormatter.FromBase64(input),
                EncodingType.Base64Any => Base64ToBinaryFormatter.FromBase64Any(input),
                EncodingType.StringAny => fromStringAny(input),
                EncodingType.Hex             => HexToBinaryFormatter.FromHex(input.AsSpan()),
                EncodingType.HexRaw          => HexToBinaryFormatter.FromHexRaw(input.AsSpan()),
                EncodingType.HexAddress      => HexToBinaryFormatter.FromHexAddr(input.AsSpan()),
                EncodingType.HexAscii        => HexToBinaryFormatter.FromHexAscii(input.AsSpan()),
                EncodingType.HexAsciiAddress => HexToBinaryFormatter.FromHexAddrAscii(input),
                EncodingType.HexAny          => HexToBinaryFormatter.FromHexAny(input),
                _                 => throw new ArgumentException("Invalid encoding type is specified.")
            };
        }

        
        if (rawData is null) {
            throw new InvalidDataException("The data is invalid.");
        }
        return rawData;
    }
    /// <summary>
    /// Attempts to determine input string format.
    /// </summary>
    /// <param name="input">Formatted string to process.</param>
    /// <returns>
    /// Resolved input string format. If format cannot be determined, <string>Binary</string> type is returned.
    /// </returns>
    /// <remarks>
    ///     Method returns <strong>Base64Header</strong> when input string contains
    ///     a PEM block whose label is unknown or whose opening and closing labels differ.
    ///     If the input contains several PEM blocks, the first block with a valid Base64 body determines the format.
    /// </remarks>
    public static EncodingType TestInputString(String input) {
        if (String.IsNullOrWhiteSpace(input)) {
            throw new InvalidDataException("Input string is null or whitespace.");
        }
        if (Base64ToBinaryFormatter.TryProbeBase64(input, out Boolean hasHeaders, out ReadOnlySpan<Char> label)) {
            return hasHeaders ? PemHeader.GetEncoding(label) : EncodingType.Base64;
        }
        if (HexToBinaryFormatter.TryProbeHexAddr(input.AsSpan(), out _)) {
            return EncodingType.HexAddress;
        }
        ReadOnlySpan<Char> trimmed = input.AsSpan().TrimStart();
        if (HexToBinaryFormatter.HasAddressPrefix(trimmed)) {
            return HexToBinaryFormatter.TryProbeHexAscii(trimmed, out _, hasAddress: true)
                ? EncodingType.HexAsciiAddress
                : EncodingType.Binary;
        }
        Byte[]? rawBytes = HexToBinaryFormatter.FromHexAddrAscii(input);
        if (rawBytes is not null) {
            return EncodingType.HexAsciiAddress;
        }
        if (HexToBinaryFormatter.TryProbeHex(input.AsSpan(), out _)) {
            return EncodingType.Hex;
        }
        if (HexToBinaryFormatter.TryProbeHexRaw(input.AsSpan(), out _, out _)) {
            return EncodingType.HexRaw;
        }

        return HexToBinaryFormatter.TryProbeHexAscii(input.AsSpan(), out _) ? EncodingType.HexAscii : EncodingType.Binary;
    }

    /// <summary>
    /// Attempts to convert input string into a 8bit byte array. This method converts each character of input
    /// string to its 8bit numerical representation.
    /// </summary>
    /// <param name="input">String to convert.</param>
    /// <returns>Decoded byte array. This method returns <c>null</c> if input string contains non-8bit characters.</returns>
    static Byte[]? fromBinary(String input) {
        Byte[] rawBytes = new Byte[input.Length];
        for (Int32 i = 0; i < input.Length; i++) {
            try {
                rawBytes[i] = (Byte)input[i];
            } catch { return null; }
        }
        return rawBytes;
    }

    static Byte[]? fromStringAny(String input) {
        if (input.Contains("-----BEGIN ")) {
            return Base64ToBinaryFormatter.FromBase64Header(input, String.Empty, true);
        }
        return Base64ToBinaryFormatter.FromBase64(input) ?? fromBinary(input);
    }
}
