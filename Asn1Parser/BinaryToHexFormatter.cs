using System;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser;

static class BinaryToHexFormatter {
    public static String ToHexRaw(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        String eol = format.GetEndOfLine();
        Int32 length = checked(rawData.Length * 2 + eol.Length);
#if NET10_0_OR_GREATER
        return String.Create(length, new HexRawState(rawData, eol, forceUpperCase), static (destination, state) => {
            Int32 written;
            if (state.ForceUpperCase) {
                _ = Convert.TryToHexString(state.Data, destination, out written);
            } else {
                _ = Convert.TryToHexStringLower(state.Data, destination, out written);
            }
            state.EndOfLine.AsSpan().CopyTo(destination.Slice(written));
        });
#else
        var sb = new StringBuilder(length);
        foreach (Byte b in rawData) {
            sb.AppendHexOctet(b, forceUpperCase);
        }

        return sb.Append(eol).ToString();
#endif
    }

#if NET10_0_OR_GREATER
    readonly ref struct HexRawState(ReadOnlySpan<Byte> data, String endOfLine, Boolean forceUpperCase) {
        public readonly ReadOnlySpan<Byte> Data = data;
        public readonly String EndOfLine = endOfLine;
        public readonly Boolean ForceUpperCase = forceUpperCase;
    }
#endif

    public static String ToHex(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        return toFormattedHex(rawData, format, forceUpperCase, includeAddress: false, includeAscii: false);
    }

    public static String ToHexAddress(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        return toFormattedHex(rawData, format, forceUpperCase, includeAddress: true, includeAscii: false);
    }

    public static String ToHexAscii(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        return toFormattedHex(rawData, format, forceUpperCase, includeAddress: false, includeAscii: true);
    }

    public static String ToHexAddressAndAscii(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        return toFormattedHex(rawData, format, forceUpperCase, includeAddress: true, includeAscii: true);
    }

    static String toFormattedHex(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase, Boolean includeAddress, Boolean includeAscii) {
        const Int32 bytesPerRow = 16;
        const Int32 asciiColumn = 51;

        String eof = format.GetEndOfLine();
        // flat is used to eliminate extra space after 8th octet for Hex when no line ending is allowed
        Boolean flat = format == EncodingFormat.NOCRLF && !includeAddress && !includeAscii;
        String rowSeparator = flat ? " " : format == EncodingFormat.NOCR ? "\n" : "\r\n";
        Int32 rowBreaks = Math.Max(0, rawData.Length - 1) / bytesPerRow;
        Int32 rowCount = rawData.IsEmpty ? 0 : rowBreaks + 1;
        // calculates the number of extra spaces after 8th octet in a row. Is zero for flat (see above)
        Int32 midpointSpaces = flat ? 0 : Math.Max(0, rawData.Length - 1) / (bytesPerRow / 2) - rowBreaks;
        Int32 addrLength = includeAddress ? getAddrLength(rawData.Length) : 0;
        Int32 addressPaneLength = includeAddress ? getAddressPaneLength(rawData.Length, rowCount, addrLength) : 0;
        Int32 rowContentLength = includeAscii
            ? checked(rawData.Length + rowCount * asciiColumn)
            : checked(rawData.Length * 2 + (rawData.Length - rowCount) + midpointSpaces);
        // sum length for StringBuilder buffer allocation
        Int32 length = checked(rowContentLength + rowBreaks * rowSeparator.Length + addressPaneLength + eof.Length);
        var sb = new StringBuilder(length);
        String digits = forceUpperCase ? "0123456789ABCDEF" : "0123456789abcdef";
        Int32 addressShift = (addrLength - 1) * 4;
        Int32 offset = 0;

        while (!rawData.IsEmpty) {
            ReadOnlySpan<Byte> row = rawData.Slice(0, Math.Min(bytesPerRow, rawData.Length));
            if (includeAddress) {
                appendAddress(sb, offset, digits, ref addressShift);
            }
            Int32 hexStart = sb.Length;
            appendHexOctets(sb, row, forceUpperCase, groupOctets: !flat);
            if (includeAscii) {
                appendAscii(sb, row, hexStart + asciiColumn);
            }

            offset += row.Length;
            rawData = rawData.Slice(row.Length);
            if (!rawData.IsEmpty) {
                sb.Append(rowSeparator);
            }
        }

        return sb.Append(eof).ToString();
    }

    #region helper methods

    static void appendHexOctets(StringBuilder sb, ReadOnlySpan<Byte> row, Boolean forceUpperCase, Boolean groupOctets) {
        const Int32 halfRowWidth = 8;
        sb.AppendHexOctet(row[0], forceUpperCase);
        for (Int32 index = 1; index < row.Length; index++) {
            sb.Append(' ', index == halfRowWidth && groupOctets ? 2 : 1);
            sb.AppendHexOctet(row[index], forceUpperCase);
        }
    }

    static void appendAddress(StringBuilder sb, Int32 offset, String digits, ref Int32 addressShift) {
        // A new hex digit is needed when the offset exceeds the current width, e.g. 0x10000 after 0xFFFF.
        if (offset >= (1L << (addressShift + 4))) {
            addressShift += 4;
        }
        // Write the most significant digit first, moving four bits at a time.
        for (Int32 shift = addressShift; shift >= 0; shift -= 4) {
            sb.Append(digits[(offset >> shift) & 0xF]);
        }
        sb.Append("    ");
    }

    static void appendAscii(StringBuilder sb, ReadOnlySpan<Byte> row, Int32 asciiStart) {
        sb.Append(' ', asciiStart - sb.Length);
        foreach (Byte value in row) {
            sb.Append(value is >= 32 and <= 126 ? (Char)value : '.');
        }
    }

    static Int32 getAddressPaneLength(Int32 inputLength, Int32 rowCount, Int32 addrLength) {
        Int32 length = checked(rowCount * (addrLength + 4));
        // Address padding sets a minimum width. Count the extra digit on each row beyond each threshold.
        for (Int64 threshold = 1L << (addrLength * 4); threshold < inputLength; threshold <<= 4) {
            length = checked(length + (Int32)((inputLength - 1 - threshold) / 16 + 1));
        }
        return length;
    }

    static Int32 getAddrLength(Int32 size) {
        Int32 div = size / 16;
        if (size % 16 > 0) { div++; }
        String h = $"{div:x}";
        return h.Length < 4
            ? 4
            : h.Length % 2 == 0 ? h.Length : h.Length + 1;
    }

    #endregion
}