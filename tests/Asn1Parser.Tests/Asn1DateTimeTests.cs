using System;
using System.Globalization;
using System.IO;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1DateTimeTests {
    static readonly TimeZoneInfo OffsetZone = TimeZoneInfo.CreateCustomTimeZone(
        "ASN.1 test UTC+02:30", TimeSpan.FromMinutes(150), "UTC+02:30", "UTC+02:30");

    [TestMethod]
    [DataRow(DateTimeKind.Utc, false)]
    [DataRow(DateTimeKind.Utc, true)]
    [DataRow(DateTimeKind.Local, false)]
    [DataRow(DateTimeKind.Local, true)]
    [DataRow(DateTimeKind.Unspecified, false)]
    [DataRow(DateTimeKind.Unspecified, true)]
    public void EncodeBothTypesWithAndWithoutZone(DateTimeKind kind, Boolean withZone) {
        var time = new DateTime(2024, 8, 7, 16, 12, 37, 153, kind);
        DateTime expectedUtc = (kind, withZone) switch {
            (DateTimeKind.Utc, _) => time,
            (DateTimeKind.Unspecified, true) => new DateTime(2024, 8, 7, 13, 42, 37, 153, DateTimeKind.Utc),
            _ => time.ToUniversalTime()
        };

        Asn1DateTime utc = withZone ? new Asn1UtcTime(time, OffsetZone) : new Asn1UtcTime(time);
        Asn1DateTime generalized = withZone ? new Asn1GeneralizedTime(time, OffsetZone) : new Asn1GeneralizedTime(time);
        assertEncoding(utc, Asn1Type.UTCTime, expectedUtc.ToString("yyMMddHHmmss'Z'", CultureInfo.InvariantCulture), expectedUtc, true);
        assertEncoding(generalized, Asn1Type.GeneralizedTime, expectedUtc.ToString("yyyyMMddHHmmss'Z'", CultureInfo.InvariantCulture), expectedUtc, false);
    }

    [TestMethod]
    [DataRow(1949, "19490101120000Z", "490101120000Z", false)]
    [DataRow(1950, "19500101120000Z", "500101120000Z", true)]
    [DataRow(2049, "20490101120000Z", "490101120000Z", true)]
    [DataRow(2050, "20500101120000Z", "500101120000Z", false)]
    public void EncodeRfcYearBoundaries(Int32 year, String generalizedPayload, String utcPayload, Boolean useUtcTime) {
        var time = new DateTime(year, 1, 1, 12, 0, 0, DateTimeKind.Utc);

        assertEncoding(new Asn1UtcTime(time), Asn1Type.UTCTime, utcPayload, time, useUtcTime);
        assertEncoding(new Asn1GeneralizedTime(time), Asn1Type.GeneralizedTime, generalizedPayload, time, !useUtcTime);
        assertEncoding(Asn1DateTime.CreateRfcDateTime(time),
            useUtcTime ? Asn1Type.UTCTime : Asn1Type.GeneralizedTime, useUtcTime ? utcPayload : generalizedPayload, time, true);
    }

    [TestMethod]
    [DataRow(1950, Asn1Type.GeneralizedTime, "19491231220000Z")]
    [DataRow(2050, Asn1Type.UTCTime, "491231220000Z")]
    public void RfcFactorySelectsTagByUtcYear(Int32 localYear, Asn1Type expectedType, String expectedPayload) {
        var time = new DateTime(localYear, 1, 1, 0, 30, 0, DateTimeKind.Unspecified);
        var expectedUtc = new DateTime(localYear - 1, 12, 31, 22, 0, 0, DateTimeKind.Utc);

        assertEncoding(Asn1DateTime.CreateRfcDateTime(time, OffsetZone), expectedType, expectedPayload, expectedUtc, true);
    }

    [TestMethod]
    [DataRow("491231235959Z", "2049-12-31 23:59:59")]
    [DataRow("500101000000Z", "1950-01-01 00:00:00")]
    [DataRow("000229123456Z", "2000-02-29 12:34:56")]
    public void DecodeUtcTime(String payload, String expectedUtc) {
        Byte[] raw = encodeTlv(Asn1Type.UTCTime, payload);

        assertDecoded(new Asn1UtcTime(raw), Asn1Type.UTCTime, parseUtc(expectedUtc).ToLocalTime(), true);
        assertDecoded(Asn1DateTime.DecodeAnyDateTime(new Asn1Reader(raw)), Asn1Type.UTCTime, parseUtc(expectedUtc).ToLocalTime(), true);
    }

    [TestMethod]
    [DataRow("19491231235959Z", "1949-12-31 23:59:59", 0L, true)]
    [DataRow("19500101000000Z", "1950-01-01 00:00:00", 0L, false)]
    [DataRow("20491231235959Z", "2049-12-31 23:59:59", 0L, false)]
    [DataRow("20500101000000Z", "2050-01-01 00:00:00", 0L, true)]
    [DataRow("2050010112Z", "2050-01-01 12:00:00", 0L, false)]
    [DataRow("205001011234Z", "2050-01-01 12:34:00", 0L, false)]
    [DataRow("2050010112.5Z", "2050-01-01 12:30:00", 0L, false)]
    [DataRow("205001011234.25Z", "2050-01-01 12:34:15", 0L, false)]
    [DataRow("20500101123456.123456789012Z", "2050-01-01 12:34:56", 1234567L, false)]
    [DataRow("20500101123456.0Z", "2050-01-01 12:34:56", 0L, false)]
    [DataRow("20500101123456+0000", "2050-01-01 12:34:56", 0L, false)]
    [DataRow("20500101123456+0230", "2050-01-01 10:04:56", 0L, false)]
    [DataRow("20500101123456-0030", "2050-01-01 13:04:56", 0L, false)]
    [DataRow("20500101123456.5-02", "2050-01-01 14:34:56", 5000000L, false)]
    [DataRow("20500101003000+02", "2049-12-31 22:30:00", 0L, false)]
    public void DecodeGeneralizedTimeWithZone(String payload, String expectedUtc, Int64 ticks, Boolean compliant) {
        Byte[] raw = encodeTlv(Asn1Type.GeneralizedTime, payload);
        DateTime expected = parseUtc(expectedUtc).AddTicks(ticks).ToLocalTime();

        assertDecoded(new Asn1GeneralizedTime(raw), Asn1Type.GeneralizedTime, expected, compliant);
        assertDecoded(Asn1DateTime.DecodeAnyDateTime(new Asn1Reader(raw)), Asn1Type.GeneralizedTime, expected, compliant);
    }

    [TestMethod]
    [DataRow("2050010112", 0, 0)]
    [DataRow("205001011234", 34, 0)]
    [DataRow("20500101123456", 34, 56)]
    [DataRow("2050010112.5", 30, 0)]
    public void DecodeGeneralizedTimeWithoutZoneAsLocal(String payload, Int32 minute, Int32 second) {
        var expected = new DateTime(2050, 1, 1, 12, minute, second, DateTimeKind.Local);

        assertDecoded(new Asn1GeneralizedTime(encodeTlv(Asn1Type.GeneralizedTime, payload)), Asn1Type.GeneralizedTime, expected, false);
    }

    [TestMethod]
    [DataRow(Asn1Type.UTCTime, "")]
    [DataRow(Asn1Type.UTCTime, "5001011200Z")]
    [DataRow(Asn1Type.UTCTime, "500101120000")]
    [DataRow(Asn1Type.UTCTime, "500101120000z")]
    [DataRow(Asn1Type.UTCTime, "500101120000+0000")]
    [DataRow(Asn1Type.UTCTime, "500101120000.1Z")]
    [DataRow(Asn1Type.UTCTime, "500101120000,1Z")]
    [DataRow(Asn1Type.UTCTime, "500229120000Z")]
    [DataRow(Asn1Type.UTCTime, "500101120060Z")]
    [DataRow(Asn1Type.UTCTime, "20500101120000Z")]
    [DataRow(Asn1Type.GeneralizedTime, "")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101Z")]
    [DataRow(Asn1Type.GeneralizedTime, "20500230120000Z")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101240000Z")]
    [DataRow(Asn1Type.GeneralizedTime, "2050010112000XZ")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000Zx")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000z")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000,5Z")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000.Z")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000.1.2Z")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000+0060")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000+2400")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000+2")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000+02:30")]
    [DataRow(Asn1Type.GeneralizedTime, "20500101120000+0000Z")]
    [DataRow(Asn1Type.GeneralizedTime, "00010101000000+01")]
    public void DecodeRejectsInvalidPayload(Asn1Type type, String payload) {
        Byte[] raw = encodeTlv(type, payload);

        Assert.ThrowsExactly<InvalidDataException>(() => Asn1DateTime.DecodeAnyDateTime(new Asn1Reader(raw)));
    }

    [TestMethod]
    public void DecodeRejectsWrongTags() {
        Byte[] utc = encodeTlv(Asn1Type.UTCTime, "500101000000Z");
        Byte[] generalized = encodeTlv(Asn1Type.GeneralizedTime, "20500101000000Z");
        Byte[] integer = { 0x02, 0x01, 0x00 };

        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new Asn1UtcTime(generalized));
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new Asn1GeneralizedTime(utc));
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => Asn1DateTime.DecodeAnyDateTime(new Asn1Reader(integer)));
    }

    static DateTime parseUtc(String value) {
        return DateTime.ParseExact(value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
    }

    static Byte[] encodeTlv(Asn1Type type, String payload) {
        Byte[] encoded = new Byte[payload.Length + 2];
        encoded[0] = (Byte)type;
        encoded[1] = (Byte)payload.Length;
        Encoding.ASCII.GetBytes(payload, 0, payload.Length, encoded, 2);
        return encoded;
    }

    static void assertEncoding(Asn1DateTime actual, Asn1Type type, String payload, DateTime expectedUtc, Boolean compliant) {
        Assert.AreSequenceEqual(encodeTlv(type, payload), actual.GetRawDataAsMemory().ToArray());
        assertDecoded(actual, type, expectedUtc.ToLocalTime(), compliant);
    }

    static void assertDecoded(Asn1DateTime actual, Asn1Type type, DateTime expected, Boolean compliant) {
        Assert.AreEqual((Byte)type, actual.Tag);
        Assert.AreEqual(DateTimeKind.Local, actual.Value.Kind);
        Assert.AreEqual(expected, actual.Value);
        Assert.AreEqual(compliant, actual.IsRfc5280Compliant);
    }
}
