using System;
using FoxLogin.Frontend;
using FoxLogin.Models;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>
/// The region of a signed-in account is read from its user id when neither the user's region
/// nor the token's <c>rgn</c> claim names it. Newer servers put their number after the region
/// (<c>usr_eu1_…</c>); older ids have none (<c>usr_eu_…</c>).
/// </summary>
public class UserIdRegionTests
{
    private static string? RegionOf(string id) =>
        FoxLoginFrontend.AccountRegion(new FoxLoginFrontend.StoredSession(
            new User { Id = id, Region = "" }, "rt", "opaque", DateTimeOffset.UtcNow, null));

    [Theory]
    [InlineData("usr_eu_8f2c91a7", "EU")]
    [InlineData("usr_eu1_8f2c91a7", "EU")]
    [InlineData("usr_tr2_1", "TR")]
    [InlineData("usr_tr12_1", "TR")]
    public void NamesTheRegion(string id, string region) => Assert.Equal(region, RegionOf(id));

    [Theory]
    [InlineData("usr_eu0_1")]
    [InlineData("usr_eu01_1")]
    [InlineData("usr_1")]
    [InlineData("")]
    public void MalformedIdsNameNoRegion(string id) => Assert.Null(RegionOf(id));
}
