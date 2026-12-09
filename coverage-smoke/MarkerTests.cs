using Xunit;
using Azesp.DevOps.Smoke;

public class MarkerTests
{
    [Fact]
    public void MarkerReturnsExpectedValue()
    {
        Assert.Equal("verified", Marker.Value);
    }
}
