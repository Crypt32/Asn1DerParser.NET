using System;

namespace SysadminsLV.Asn1Parser;
static class Base64ToBinaryFormatter {
    /// <summary>
    /// Converts the specified string, which encodes binary data as base-64 digits, to
    /// an equivalent 8-bit unsigned integer array.
    /// </summary>
    /// <param name="input">The string to convert.</param>
    /// <returns>An array of 8-bit unsigned integers that is equivalent to <strong>input</strong>.</returns>
    public static Byte[]? FromBase64(String input) {
        try {
            return Convert.FromBase64String(input.Trim());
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
    public static Byte[]? FromBase64Header(String input, String headerName, Boolean skipHeaderValidation = false) {
        if (!tryGetPemBody(input, headerName, skipHeaderValidation, out ReadOnlySpan<Char> body)) {
            return null;
        }

        try {
            return Convert.FromBase64String(body.ToString());
        } catch {
            return null;
        }
    }

    public static Boolean IsBase64(String input) {
        return isBase64Body(input.AsSpan().Trim());
    }

    public static Boolean IsBase64Header(String input, String headerName, Boolean skipHeaderValidation = false) {
        return tryGetPemBody(input, headerName, skipHeaderValidation, out ReadOnlySpan<Char> body)
            && isBase64Body(body);
    }

    static Boolean tryGetPemBody(String input, String headerName, Boolean skipHeaderValidation, out ReadOnlySpan<Char> body) {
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
        Int32 headerEndPos = skipHeaderValidation
            // 10 is the length of mandatory '-----BEGIN' header part. Seek after mandatory part and look where
            // terminating 5-dash sequence begins and append the length of 5-dash. This is the end of header and
            // where body begins.
            ? input.IndexOf("-----", start + 10, StringComparison.Ordinal) + 5
            : start + header.Length;
        // search for footer starting with  header end position. Empty
        Int32 footerStartPos = input.IndexOf(footer, headerEndPos, StringComparison.Ordinal);
        if (footerStartPos < 0) {
            // we found PEM header, but no PEM footer, or the order is wrong (footer defined before header)
            return false;
        }

        body = input.AsSpan(headerEndPos, footerStartPos - headerEndPos);
        return true;
    }

    static Boolean isBase64Body(ReadOnlySpan<Char> body) {
        Int32 digits = 0;
        Int32 padding = 0;
        foreach (Char c in body) {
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
                return false;
            }
        }
        return ((digits + padding) & 3) == 0;
    }

    static Boolean isBase64Digit(Char c) {
        return (UInt32)((c | 0x20) - 'a') <= 25
            || (UInt32)(c - '0') <= 9
            || c is '+' or '/';
    }

    /// <summary>
    /// Attempts to convert the specified string, which encodes binary data as base64 digits with
    /// or without PEM header and footer, to an equivalent 8-bit unsigned integer array.
    /// </summary>
    /// <param name="input">Base64 formatted string with optional PEM header and footer.</param>
    /// <returns>
    ///     An array of 8-bit unsigned integers that is equivalent to input, or <c>null</c> if input string doesn't represent
    ///     valid Base64 or PEM formatted string.
    /// </returns>
    public static Byte[]? FromBase64Any(String input) {
        if (input.Contains("-----BEGIN ")) {
            // if input string contains PEM begin sequence, then try only Base64 with header and footer
            // without strict validation.
            return FromBase64Header(input, String.Empty, true);
        }
        // if there is no PEM found, then try raw base64.
        return FromBase64(input);
    }
}
