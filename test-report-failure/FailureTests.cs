using Xunit;

public class FailureTests
{
    [Fact]
    public void ExpectedFailure() => Assert.True(false, "Intentional CI failure fixture");
}
