using System;
using System.Collections.Generic;

namespace SysadminsLV.Asn1Parser;
static class HexToBinaryFormatter {
    static readonly Char[] _delimiters = [' ', '-', ':', '\t', '\n', '\r'];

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

    /* Rules:
     * 1) Trim leading and trailing whitespace from the entire input.
     * 2) hex octet must be paired with hex chars, e.g. 0f, 08, not 8, f.
     * 3) adjacent octets must be separated by one or more delimiter chars.
     * 4) at least two octets and an internal delimiter are required.
     * 5) delimiter runs are also allowed before the first and after the last octet.
     */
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

    static Boolean scanHex(ReadOnlySpan<Char> input, Span<Byte> destination, out Int32 byteCount) {
        byteCount = 0;
        Int32 count = 0;
        Int32 offset = 0;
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

            if (offset < input.Length && !testDelimiter(input[offset])) {
                return false;
            }
            while (offset < input.Length && testDelimiter(input[offset])) {
                offset++;
            }
        }

        if (count < 2) {
            return false;
        }
        byteCount = count;

        return true;
    }
    /* Rules:
     * 1) Trim leading and trailing whitespace from the entire input.
     * 2) Address lines are separated by CR, LF or CRLF. Blank lines and indentation are allowed.
     * 3) An address is a run of 4 to 8 hex chars followed by at least one space or tab.
     * 4) Each address line contains 1 to 16 complete two-digit hex octets.
     * 5) Adjacent octets are separated by one or more delimiter chars on the same line.
     * 6) Only spaces and tabs may follow the last octet on a line.
     */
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
            Int32 offset = 0;
            while (offset < line.Length && offset < 8 && testHexChar(line[offset])) {
                offset++;
            }

            // R3: address field must contain 4 to 8 hex chars and be followed by at least one space or tab.
            if (offset < 4 || offset == line.Length || line[offset] is not (' ' or '\t')) {
                return false;
            }

            // feed cursor to the first non-whitespace char after address field. If line is empty, break the loop.
            do {
                offset++;
            } while (offset < line.Length && line[offset] is ' ' or '\t');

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

    /* Rules:
     * 1) if line is full (16 octets) loop until first non whitespace character. Once reached, start ascii decoding
     * 2) before and after ascii only whitespace chars are allowed. EOL = true
     * 3) ascii must not contain symbols <32 or >126
     * 4) new line appears after first \n char. EOL = false
     * 5) if read octet count less than three (3) and hex is followed by hex char -- invalidate the string
     * 6) if hex is followed by non-whitespace char, start ascii decoding
     * 7) if line is not complete, but faced non-delimiter char, consider this as a start of ascii and start decoding
     * 8) only whitespace chars are allowed after required number of ascii chars. EOF=true.
     * 9) invalidate string if any non-whitespace occured after EOF.
     * 10) ascii char count must be less or equals to octetCount
     */
    public static Byte[]? FromHexAscii(String input) {
        Byte octetCount = 0;
        Boolean asciiReached = false;
        String ascii = String.Empty;
        var bytes = new List<Byte>(input.Length / 3);
        for (Int32 i = 0; i < input.Length; i++) {
            // do not allow more hex octets after full line. Treat them as ascii characters.
            if (octetCount == 16) {
                // rule 1
                if (asciiReached) {
                    if (input[i] >= 32 && input[i] < 127) {
                        ascii += input[i];
                        // rule 10
                        if (ascii.TrimEnd().Length > octetCount) {
                            return null;
                        }
                    } else if (input[i] == '\n') {
                        asciiReached = false;
                        ascii = String.Empty;
                        octetCount = 0;
                    } else if (!testWhitespace(input[i])) {
                        return null;
                    }
                } else {
                    if (!testWhitespace(input[i])) {
                        ascii += input[i];
                        asciiReached = true;
                    }
                }
            } else {
                if (asciiReached) {
                    if (input[i] >= 32 && input[i] < 127) {
                        ascii += input[i];
                        // rule 10
                        if (ascii.TrimEnd(_delimiters).Length > octetCount) {
                            return null;
                        }
                    } else if (!testWhitespace(input[i])) {
                        // rule 9
                        return null;
                    }
                } else if (testHexChar(input[i]) && i + 1 < input.Length && testHexChar(input[i + 1])) {
                    bytes.Add((Byte)(hexCharToByte(input[i]) << 4 | hexCharToByte(input[i + 1])));
                    octetCount++;
                    i++;
                    if (i + 1 < input.Length) {
                        // rule 5
                        if (octetCount < 3 && testHexChar(input[i + 1])) {
                            return null;
                        }
                        // rule 6
                        if (!testDelimiter(input[i + 1])) {
                            asciiReached = true;
                        }
                    }
                } else if (!testDelimiter(input[i])) {
                    asciiReached = true;
                }
            }
        }
        return bytes.ToArray();
    }
    /* Rules:
     * same for 'fromHexAddr' and 'fromHexAddrAscii'
     */
    public static Byte[]? FromHexAddrAscii(String input) {
        Byte octetCount = 0;
        Boolean addressReached = false, asciiReached = false;
        String ascii = String.Empty;
        var bytes = new List<Byte>(input.Length / 3);
        for (Int32 i = 0; i < input.Length; i++) {
            if (octetCount == 0 && !addressReached) {
                // attempt to resolve if address octet is reached
                if (testHexChar(input[i])) {
                    Int32 remaining = input.Length - i - 1;
                    Boolean eof = false;
                    if (remaining >= 8) {
                        remaining = 8;
                    } else {
                        // last line and we may expect only address field without any hex data
                        eof = true;
                    }
                    if (i + 4 < input.Length) {
                        Int32 addrEndIndex = input.IndexOfAny(_delimiters, i, remaining);
                        // if there are no valid whitespace within 8 chars, invalidate string
                        if (addrEndIndex < 0) {
                            // we reached end of file and there is address field without hex bytes
                            if (eof) {
                                i = i + remaining;
                                continue;
                            }
                            return null;
                        }
                        for (Int32 n = i; n < addrEndIndex; n++) {
                            // invalidate string if address field do not contain valid hex char
                            if (!testHexChar(input[n])) {
                                return null;
                            }
                        }
                        // if we reached so far, move pointer to first whitespace char after address field
                        i = addrEndIndex;
                        addressReached = true;
                    }
                } else if (!testWhitespaceLimited(input[i])) {
                    // invalidate the string if address field do not contain hex or limited whitespace char
                    return null;
                }
            } else if (octetCount == 16) {
                if (asciiReached) {
                    if (input[i] >= 32 && input[i] < 127) {
                        ascii += input[i];
                        // rule 10
                        if (ascii.TrimEnd().Length > octetCount) { return null; }
                    } else if (input[i] == '\n') {
                        asciiReached = false;
                        addressReached = false;
                        ascii = String.Empty;
                        octetCount = 0;
                    } else if (!testWhitespace(input[i])) {
                        return null;
                    }
                } else {
                    if (!testWhitespace(input[i])) {
                        ascii += input[i];
                        asciiReached = true;
                    }
                }
            } else {
                if (asciiReached) {
                    if (input[i] >= 32 && input[i] < 127) {
                        ascii += input[i];
                        // rule 10
                        if (ascii.TrimEnd(_delimiters).Length > octetCount) { return null; }
                    } else if (!testWhitespace(input[i])) {
                        // rule 9
                        return null;
                    }
                } else if (testHexChar(input[i]) && i + 1 < input.Length && testHexChar(input[i + 1])) {
                    bytes.Add((Byte)(hexCharToByte(input[i]) << 4 | hexCharToByte(input[i + 1])));
                    octetCount++;
                    i++;
                    if (i + 1 < input.Length) {
                        // rule 5
                        if (octetCount < 3 && testHexChar(input[i + 1])) {
                            return null;
                        }
                        // rule 6
                        if (!testDelimiter(input[i + 1])) {
                            asciiReached = true;
                        }
                    }
                } else if (!testDelimiter(input[i])) {
                    asciiReached = true;
                }
            }
        }
        return bytes.ToArray();
    }

    public static Byte[]? FromHexAny(String input) {
        return FromHexAddr(input.AsSpan()) ??
            FromHexAddrAscii(input) ??
            FromHex(input.AsSpan()) ??
            FromHexRaw(input.AsSpan()) ??
            FromHexAscii(input);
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
    static Boolean testWhitespaceLimited(Char c) {
        return c is ' ' or '\t' or '\r';
    }
    static Boolean testDelimiter(Char c) {
        return c is ' ' or '-' or ':' or '\t' or '\n' or '\r';
    }
    static Boolean testHexChar(Char c) {
        // valid chars: 0-9, A-F, a-f
        return c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F';
    }
}
