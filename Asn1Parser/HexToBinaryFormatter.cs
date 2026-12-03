using System;

namespace SysadminsLV.Asn1Parser;
static class HexToBinaryFormatter {

    /* Rules:
     * 1) Trim leading and trailing whitespace from the entire input.
     * 2) Must contain only hex chars, no delimiters allowed.
     */
    public static Boolean TryProbeHexRaw(ReadOnlySpan<Char> input, out ReadOnlySpan<Char> hex, out Int32 byteCount) {
        hex = input.Trim();
        byteCount = 0;
        if ((hex.Length & 1) != 0) {
            return false;
        }
        foreach (Char c in hex) {
            if (!testHexChar(c)) {
                return false;
            }
        }

        byteCount = hex.Length / 2;

        return true;
    }

    public static Byte[]? FromHexRaw(ReadOnlySpan<Char> input) {
        if (!TryProbeHexRaw(input, out ReadOnlySpan<Char> hex, out Int32 byteCount)) {
            return null;
        }
        if (hex.IsEmpty) {
            return [];
        }
        Byte[] bytes = new Byte[byteCount];
        for (Int32 i = 0; i < bytes.Length; i++) {
            Int32 offset = i * 2;
            bytes[i] = (Byte)(hexCharToByte(hex[offset]) << 4 | hexCharToByte(hex[offset + 1]));
        }

        return bytes;
    }

    public static Boolean TryProbeHex(ReadOnlySpan<Char> input, out Int32 byteCount) {
        return scanHex(input.Trim(), default, out byteCount);
    }

    public static Byte[]? FromHex(ReadOnlySpan<Char> input) {
        input = input.Trim();
        if (!scanHex(input, default, out Int32 byteCount)) {
            return null;
        }

        Byte[] bytes = new Byte[byteCount];
        scanHex(input, bytes, out _);

        return bytes;
    }

    /* Rules:
     * 1) Trim leading and trailing whitespace from the entire input.
     * 2) hex octet must be paired with hex chars, e.g. 0f, 08, not 8, f.
     * 3) Each group contains one or more complete octets without delimiters.
     * 4) At least two groups separated by one or more delimiters are required.
     * 5) Delimiter runs are also allowed before the first and after the last group.
     */
    static Boolean scanHex(ReadOnlySpan<Char> input, Span<Byte> destination, out Int32 byteCount) {
        byteCount = 0;
        Int32 count = 0;
        Int32 offset = 0;
        Boolean hasInternalDelimiter = false;
        while (offset < input.Length && testDelimiter(input[offset])) {
            offset++;
        }

        while (offset < input.Length) {
            if (input.Length - offset < 2 || !testHexChar(input[offset]) || !testHexChar(input[offset + 1])) {
                return false;
            }
            if (!destination.IsEmpty) {
                destination[count] = (Byte)((hexCharToByte(input[offset]) << 4) | hexCharToByte(input[offset + 1]));
            }
            count++;
            offset += 2;

            Int32 delimiterStart = offset;
            while (offset < input.Length && testDelimiter(input[offset])) {
                offset++;
            }
            hasInternalDelimiter |= offset > delimiterStart && offset < input.Length;
        }

        if (!hasInternalDelimiter) {
            return false;
        }
        byteCount = count;

        return true;
    }
    
    public static Boolean TryProbeHexAddr(ReadOnlySpan<Char> input, out Int32 byteCount) {
        return scanHexAddr(input.Trim(), default, out byteCount);
    }

    public static Byte[]? FromHexAddr(ReadOnlySpan<Char> input) {
        input = input.Trim();
        if (!scanHexAddr(input, default, out Int32 byteCount)) {
            return null;
        }

        Byte[] bytes = new Byte[byteCount];
        scanHexAddr(input, bytes, out _);

        return bytes;
    }

    /* Rules:
     * 1) Trim leading and trailing whitespace from the entire input.
     * 2) Address lines are separated by CR, LF or CRLF. Blank lines and indentation are allowed.
     * 3) An address has an optional 0x prefix, then 4 to 8 hex chars, an optional colon, and at least one space or tab.
     * 4) Each address line contains 1 to 16 complete two-digit hex octets.
     * 5) Adjacent octets are separated by one or more delimiter chars on the same line.
     * 6) Only spaces and tabs may follow the last octet on a line.
     */
    static Boolean scanHexAddr(ReadOnlySpan<Char> input, Span<Byte> destination, out Int32 byteCount) {
        byteCount = 0;
        Int32 count = 0;
        while (!input.IsEmpty) {
            Int32 lineStart = 0;
            // R1: feed cursor to first non-whitespace char. If line is empty, break the loop.
            while (lineStart < input.Length && testWhitespace(input[lineStart])) {
                lineStart++;
            }
            input = input.Slice(lineStart);
            if (input.IsEmpty) {
                break;
            }

            Int32 lineEnd = input.IndexOfAny('\r', '\n');

            // read line and trim trailing whitespace. If line is empty, break the loop.
            ReadOnlySpan<Char> line = lineEnd < 0 ? input : input.Slice(0, lineEnd);
            input = lineEnd < 0 ? default : input.Slice(lineEnd + 1);
            line = line.TrimEnd(" \t".AsSpan());

            // attempt to read address field.
            if (!tryReadAddress(line, out Int32 offset)) {
                return false;
            }

            // R4-R6, try to read octets until the end of the line. If line is empty, break the loop.
            Int32 octetCount = 0;
            while (offset < line.Length) {
                if (octetCount == 16 || line.Length - offset < 2 || !testHexChar(line[offset]) || !testHexChar(line[offset + 1])) {
                    return false;
                }
                if (!destination.IsEmpty) {
                    destination[count] = (Byte)((hexCharToByte(line[offset]) << 4) | hexCharToByte(line[offset + 1]));
                }
                count++;
                octetCount++;
                offset += 2;
                if (offset == line.Length) {
                    break;
                }
                if (line[offset] == ' ' && offset + 1 < line.Length && !testDelimiter(line[offset + 1])) {
                    offset++;
                    continue;
                }
                if (!testDelimiter(line[offset])) {
                    return false;
                }
                do {
                    offset++;
                } while (offset < line.Length && testDelimiter(line[offset]));
                if (offset == line.Length) {
                    return false;
                }
            }
        }

        byteCount = count;

        return count != 0;
    }

    public static Boolean TryProbeHexAscii(ReadOnlySpan<Char> input, out Int32 byteCount) {
        return scanHexAscii(input.TrimStart(), default, out byteCount, hasAddress: false);
    }

    public static Byte[]? FromHexAscii(ReadOnlySpan<Char> input) {
        return fromHexAscii(input, hasAddress: false);
    }

    static Byte[]? fromHexAscii(ReadOnlySpan<Char> input, Boolean hasAddress) {
        input = input.TrimStart();
        if (!scanHexAscii(input, default, out Int32 byteCount, hasAddress)) {
            return null;
        }

        Byte[] bytes = new Byte[byteCount];
        scanHexAscii(input, bytes, out _, hasAddress);

        return bytes;
    }

    /* Rules:
     * 1) Skip leading whitespace in the input and blank lines. Preserve trailing spaces on data lines.
     * 2) Each line contains 1 to 16 complete two-digit hex octets separated by one or two spaces.
     * 3) After an octet, a tab, three or more spaces, or a non-hex char starts the ASCII section.
     * 4) The ASCII section contains exactly one character per octet and ends at CR, LF or end of input.
     */
    static Boolean scanHexAscii(ReadOnlySpan<Char> input, Span<Byte> destination, out Int32 byteCount, Boolean hasAddress) {
        byteCount = 0;
        Int32 count = 0;
        while (!input.IsEmpty) {
            Int32 lineEnd = input.IndexOfAny('\r', '\n');
            ReadOnlySpan<Char> line = lineEnd < 0 ? input : input.Slice(0, lineEnd);
            input = lineEnd < 0 ? default : input.Slice(lineEnd + 1);
            // R1.
            line = line.TrimStart(" \t".AsSpan());
            if (line.IsEmpty) {
                continue;
            }

            Int32 offset = 0;
            if (hasAddress && !tryReadAddress(line, out offset)) {
                return false;
            }
            Int32 octetCount = 0;
            while (true) {
                // if we reached 16 octets, or there are less than 2 chars left in the line, or the next two chars are not hex, return false
                // the encoding is invalid.
                if (octetCount == 16 || line.Length - offset < 2 || !testHexChar(line[offset]) || !testHexChar(line[offset + 1])) {
                    return false;
                }
                if (!destination.IsEmpty) {
                    destination[count] = (Byte)((hexCharToByte(line[offset]) << 4) | hexCharToByte(line[offset + 1]));
                }
                count++;
                octetCount++;
                offset += 2;

                // try to determine if we reached the end of the octet section. If we reached the end of the line, break the loop.
                Int32 spaces = 0;
                while (offset < line.Length && spaces < 3 && line[offset] == ' ') {
                    offset++;
                    spaces++;
                }
                // R3
                if (spaces == 3) {
                    Int32 asciiStart = line.Length - octetCount;
                    while (offset < asciiStart && line[offset] == ' ') {
                        offset++;
                    }
                    if (offset != asciiStart) {
                        return false;
                    }
                    break;
                }
                if (offset == line.Length) {
                    return false;
                }
                // R3
                if (line[offset] == '\t') {
                    offset++;
                    if (line.Length - offset != octetCount) {
                        return false;
                    }
                    break;
                }
                // R3
                if (!testHexChar(line[offset])) {
                    if (line.Length - offset != octetCount) {
                        return false;
                    }
                    break;
                }
                if (spaces == 0) {
                    return false;
                }
            }
        }

        byteCount = count;

        return count != 0;
    }

    /* Rules:
     * Apply the HexAddress address-field rules and the HexAscii octet and ASCII-column rules to each line.
     */
    public static Boolean TryProbeHexAddrAscii(ReadOnlySpan<Char> input, out Int32 byteCount) {
        return scanHexAscii(input.TrimStart(), default, out byteCount, hasAddress: true);
    }

    public static Byte[]? FromHexAddrAscii(ReadOnlySpan<Char> input) {
        return fromHexAscii(input, hasAddress: true);
    }


    public static Byte[]? FromHexAny(ReadOnlySpan<Char> input) {
        Byte[]? bytes = FromHexAddr(input) ?? FromHexAddrAscii(input);
        if (bytes is not null || HasAddressPrefix(input.TrimStart())) {
            return bytes;
        }

        return FromHex(input) ?? FromHexRaw(input) ?? FromHexAscii(input);
    }

    public static Boolean HasAddressPrefix(ReadOnlySpan<Char> input) {
        return input.Length >= 2 && input[0] == '0' && input[1] is 'x' or 'X';
    }

    static Boolean tryReadAddress(ReadOnlySpan<Char> line, out Int32 offset) {
        Int32 start = HasAddressPrefix(line) ? 2 : 0;
        offset = start;
        while (offset < line.Length && offset - start < 8 && testHexChar(line[offset])) {
            offset++;
        }
        if (offset - start < 4 || offset == line.Length) {
            return false;
        }
        if (line[offset] == ':') {
            offset++;
        }
        if (offset == line.Length || line[offset] is not (' ' or '\t')) {
            return false;
        }
        do {
            offset++;
        } while (offset < line.Length && line[offset] is ' ' or '\t');

        return offset < line.Length;
    }

    // unchecked.
    static Byte hexCharToByte(Char c) {
        return c switch {
            >= '0' and <= '9' => (Byte)(c - '0'),
            >= 'a' and <= 'f' => (Byte)(c - 'a' + 10),
            _ => (Byte)(c - 'A' + 10)
        };
    }


    static Boolean testWhitespace(Char c) {
        return c is ' ' or '\t' or '\r' or '\n';
    }
    public static ReadOnlySpan<Char> TrimHexDelimiters(ReadOnlySpan<Char> input, out Int32 leadingDelimiters) {
        leadingDelimiters = 0;
        Int32 end = input.Length;
        while (leadingDelimiters < end && testDelimiter(input[leadingDelimiters])) {
            leadingDelimiters++;
        }
        while (end > leadingDelimiters && testDelimiter(input[end - 1])) {
            end--;
        }

        return input.Slice(leadingDelimiters, end - leadingDelimiters);
    }

    static Boolean testDelimiter(Char c) {
        return c is ' ' or '-' or ':' or '\t' or '\n' or '\r';
    }
    static Boolean testHexChar(Char c) {
        // valid chars: 0-9, A-F, a-f
        return c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F';
    }
}
