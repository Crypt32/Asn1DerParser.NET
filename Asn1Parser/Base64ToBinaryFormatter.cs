using System;

#if NET10_0_OR_GREATER
using System.Buffers.Text;
#endif

namespace SysadminsLV.Asn1Parser;
static class Base64ToBinaryFormatter {
    #region Base64/PEM decoders

    /// <summary>
    /// Converts the specified string, which encodes binary data as base-64 digits, to
    /// an equivalent 8-bit unsigned integer array.
    /// </summary>
    /// <param name="input">The string to convert.</param>
    /// <param name="originalInput">The original string when input spans the entire string.</param>
    /// <returns>An array of 8-bit unsigned integers that is equivalent to <strong>input</strong>.</returns>
    public static Byte[]? FromBase64(ReadOnlySpan<Char> input, String? originalInput) {
        try {
#if NET10_0_OR_GREATER
            return decodeBase64(input.Trim());
#else
            return Convert.FromBase64String(originalInput?.Trim() ?? input.Trim().ToString());
#endif
        } catch {
            return null;
        }
    }

    /// <summary>
    /// Attempts to convert the specified string, which encodes binary data as base-64 digits with PEM header and footer,
    /// to an equivalent 8-bit unsigned integer array.
    /// </summary>
    /// <param name="input">The string to convert.</param>
    /// <param name="headerName">
    ///     Specifies the header name. This parameter MUS NOT include 5-dash sequence and BEGIN/END constants.
    ///     This parameter is ignored if <strong>skipHeaderValidation</strong> parameter is set to <c>true</c>.
    /// </param>
    /// <param name="skipHeaderValidation">
    ///     Skips strict PEM header and footer check. By default, this method checks for exact PEM header and footer
    ///     specified in <strong>header</strong> parameter, which includes only name, without fixed (5-dash sequences,
    ///     BEGIN and END constants).
    ///     <para>
    ///     When this parameter is set to <c>true</c>, then <strong>headerName</strong> parameter is ignored and method will
    ///     attempt to find any properly PEM formatted header and footer, even if PEM header and footer names don't match.
    ///     For example, the following sequence would also be considered valid:
    ///     <code>
    /// -----BEGIN CERTIFICATE-----
    /// MIIDBjCCAm8CAQAwcTERMA8GA1UEAxMIcXV1eC5jb20xDzANBgNVBAsTBkJyYWlu
    /// czEWMBQGA1UEChMNRGV2ZWxvcE1lbnRvcjERMA8GA1UEBxMIVG9ycmFuY2UxEzAR
    /// BgNVBAgTCkNhbGlmb3JuaWExCzAJBgNVBAYTAlVTMIGfMA0GCSqGSIb3DQEBAQUA
    /// &lt;...&gt;
    /// -----END X509 CRL-----
    ///     </code>
    ///     </para>
    /// </param>
    /// <returns>An array of 8-bit unsigned integers that is equivalent to input, or <c>null</c> if no valid PEM header was found.</returns>
    public static Byte[]? FromBase64Header(ReadOnlySpan<Char> input, String headerName, Boolean skipHeaderValidation = false) {
        if (!tryGetPemBody(input, headerName, skipHeaderValidation, out ReadOnlySpan<Char> body)) {
            return null;
        }

        try {
#if NET10_0_OR_GREATER
            return decodeBase64(body);
#else
            return Convert.FromBase64String(body.ToString());
#endif
        } catch {
            return null;
        }
    }

#if NET10_0_OR_GREATER
    static Byte[]? decodeBase64(ReadOnlySpan<Char> body) {
        if (!Base64.IsValid(body, out Int32 decodedLength)) {
            // Convert also accepts nonzero unused bits in the last Base64 quartet.
            return Convert.FromBase64String(body.ToString());
        }
        if (decodedLength == 0) {
            return [];
        }

        Byte[] result = new Byte[decodedLength];
        return Convert.TryFromBase64Chars(body, result, out Int32 written) && written == result.Length
            ? result
            : null;
    }
#endif
    /// <summary>
    /// Attempts to convert the specified string, which encodes binary data as base64 digits with
    /// or without PEM header and footer, to an equivalent 8-bit unsigned integer array.
    /// </summary>
    /// <param name="input">Base64 formatted string with optional PEM header and footer.</param>
    /// <param name="originalInput">The original string when input spans the entire string.</param>
    /// <returns>
    ///     An array of 8-bit unsigned integers that is equivalent to input, or <c>null</c> if input string doesn't represent
    ///     valid Base64 or PEM formatted string.
    /// </returns>
    public static Byte[]? FromBase64Any(ReadOnlySpan<Char> input, String? originalInput) {
        if (input.Contains("-----BEGIN ", StringComparison.Ordinal)) {
            // if input string contains PEM begin sequence, then try only Base64 with header and footer
            // without strict validation.
            return FromBase64Header(input, String.Empty, true);
        }
        // if there is no PEM found, then try raw base64.
        return FromBase64(input, originalInput);
    }

    static Boolean tryGetPemBody(ReadOnlySpan<Char> input, String headerName, Boolean skipHeaderValidation, out ReadOnlySpan<Char> body) {
        body = default;
        String header, footer;
        if (skipHeaderValidation) {
            header = "-----BEGIN ";
            footer = "-----END ";
        } else {
            header = $"-----BEGIN {headerName.Trim()}-----";
            footer = $"-----END {headerName.Trim()}-----";
        }
        // search for header (uppercase) start position
        Int32 start = input.IndexOf(header, StringComparison.Ordinal);
        if (start < 0) {
            // if we don't find header, then it is not valid PEM header. End here.
            return false;
        }
        ReadOnlySpan<Char> afterHeader = input.Slice(start + header.Length);
        if (skipHeaderValidation) {
            Int32 delimiterOffset = afterHeader.IndexOf("-----".AsSpan());
            if (delimiterOffset < 0) {
                return false;
            }
            afterHeader = afterHeader.Slice(delimiterOffset + 5);
        }
        Int32 footerStartPos = afterHeader.IndexOf(footer, StringComparison.Ordinal);
        if (footerStartPos < 0) {
            // we found PEM header, but no PEM footer, or the order is wrong (footer defined before header)
            return false;
        }

        body = afterHeader.Slice(0, footerStartPos);

        return true;
    }

    #endregion


    #region Base64/PEM probing

    /// <summary>
    /// Attempts to determine if the provided input string contains Base64-encoded data, optionally enclosed
    /// within PEM headers, and extracts the label from the headers if present.
    /// </summary>
    /// <param name="input">The input string to analyze for Base64-encoded data.</param>
    /// <param name="hasHeaders">
    /// When this method returns, contains <see langword="true"/> if the input contains PEM headers; otherwise, <see langword="false"/>.
    /// </param>
    /// <param name="label">
    /// When this method returns, contains the label extracted from the PEM headers if present; otherwise, contains the default value.
    /// If <paramref name="hasHeaders"/> is <see langword="true"/>, and this parameter is empty, then the PEM headers are malformed.
    /// </param>
    /// <param name="requestedEncoding">The Base64 or PEM format to check.</param>
    /// <param name="binaryLength">When this method returns, contains the decoded byte count on success, or zero on failure.</param>
    /// <param name="offset">Character offset of the selected fragment.</param>
    /// <param name="length">Length of the selected fragment in characters.</param>
    /// <returns>
    /// <see langword="true"/> if the input contains valid Base64-encoded data, with or without PEM headers; otherwise, <see langword="false"/>.
    /// </returns>
    public static Boolean TryProbeBase64(ReadOnlySpan<Char> input, EncodingType requestedEncoding, out Boolean hasHeaders, out ReadOnlySpan<Char> label, out Int32 binaryLength, out Int32 offset, out Int32 length) {
        hasHeaders = false;
        label = default;
        binaryLength = 0;
        offset = 0;
        length = 0;
        ReadOnlySpan<Char> remaining = input;
        if (requestedEncoding is EncodingType.Base64 or EncodingType.Base64Any) {
            remaining = remaining.TrimStart();
            ReadOnlySpan<Char> rawBody = remaining.TrimEnd();
            if (scanBase64Body(rawBody, out Int32 rawLength, out Int32 rawByteCount) && rawLength == rawBody.Length) {
                binaryLength = rawByteCount;
                offset = input.Length - remaining.Length;
                length = rawBody.Length;

                return true;
            }
            if (requestedEncoding == EncodingType.Base64) {
                return false;
            }

            // The Base64 scan stops at or before the first dash, so no PEM marker was skipped.
            remaining = remaining.Slice(rawLength);
        }
        ReadOnlySpan<Char> requiredLabel = requestedEncoding is EncodingType.Base64Any or EncodingType.Base64Header
            ? default
            : PemHeader.GetHeader(requestedEncoding).Header.AsSpan();
        hasHeaders = tryProbePem(remaining, requiredLabel, out label, out binaryLength, out offset, out length);
        if (hasHeaders) {
            offset += input.Length - remaining.Length;
        }

        return hasHeaders;
    }

    static Boolean tryProbePem(ReadOnlySpan<Char> remaining, scoped ReadOnlySpan<Char> requiredLabel, out ReadOnlySpan<Char> label, out Int32 binaryLength, out Int32 offset, out Int32 length) {
        const String begin = "-----BEGIN ";
        const String end = "-----END ";
        const String delimiter = "-----";
        label = default;
        binaryLength = 0;
        offset = 0;
        length = 0;
        Int32 inputLength = remaining.Length;
        while (true) {
            Int32 beginOffset = remaining.IndexOf(begin.AsSpan());
            if (beginOffset < 0) {
                return false;
            }
            Int32 blockStart = inputLength - remaining.Length + beginOffset;
            remaining = remaining.Slice(beginOffset + begin.Length);
            Int32 labelLength = remaining.IndexOf(delimiter.AsSpan());
            if (labelLength < 0) {
                return false;
            }
            ReadOnlySpan<Char> beginLabel = remaining.Slice(0, labelLength);
            remaining = remaining.Slice(labelLength);
            if (remaining.StartsWith(begin.AsSpan())
                || (!requiredLabel.IsEmpty && !beginLabel.SequenceEqual(requiredLabel))) {
                continue;
            }
            remaining = remaining.Slice(delimiter.Length);

            // A dash cannot occur in Base64. Leave the marker in remaining so a
            // nested BEGIN can still be considered on the next iteration.
            Int32 markerOffset = remaining.IndexOf('-');
            if (markerOffset < 0) {
                return false;
            }
            ReadOnlySpan<Char> body = remaining.Slice(0, markerOffset);
            remaining = remaining.Slice(markerOffset);
            if (!remaining.StartsWith(end.AsSpan())) {
                continue;
            }

            ReadOnlySpan<Char> footer = remaining.Slice(end.Length);
            Boolean matchingLabels = footer.StartsWith(beginLabel, StringComparison.Ordinal)
                                     && footer.Slice(beginLabel.Length).StartsWith(delimiter.AsSpan());
            if (!requiredLabel.IsEmpty && !matchingLabels) {
                continue;
            }
            if (!scanBase64Body(body, out Int32 bodyLength, out Int32 bodyByteCount) || bodyLength != body.Length) {
                continue;
            }
            if (matchingLabels) {
                label = beginLabel;
            }
            binaryLength = bodyByteCount;
            offset = blockStart;
            Int32 footerLength = beginLabel.Length + delimiter.Length;
            if (!matchingLabels) {
                Int32 lineEnd = footer.IndexOfAny('\r', '\n');
                ReadOnlySpan<Char> footerLine = lineEnd < 0 ? footer : footer.Slice(0, lineEnd);
                Int32 footerDelimiter = footerLine.IndexOf(delimiter.AsSpan());
                footerLength = footerDelimiter < 0 ? footerLine.Length : footerDelimiter + delimiter.Length;
            }
            length = inputLength - footer.Length + footerLength - blockStart;

            return true;
        }
    }

    static Boolean scanBase64Body(ReadOnlySpan<Char> body, out Int32 length, out Int32 binaryLength) {
        binaryLength = 0;
        Int32 digits = 0;
        Int32 padding = 0;
        for (length = 0; length < body.Length; length++) {
            Char c = body[length];
            if (isBase64Digit(c)) {
                if (padding != 0) {
                    return false;
                }
                digits++;
            } else if (c == '=') {
                if (++padding > 2) {
                    return false;
                }
            } else if (c is not (' ' or '\t' or '\r' or '\n')) {
                break;
            }
        }
        Int32 quartetLength = digits + padding;
        if ((quartetLength & 3) != 0) {
            return false;
        }
        binaryLength = quartetLength / 4 * 3 - padding;

        return true;
    }

    static Boolean isBase64Digit(Char c) {
        return (UInt32)((c | 0x20) - 'a') <= 25
               || (UInt32)(c - '0') <= 9
               || c is '+' or '/';
    }

    #endregion
}
