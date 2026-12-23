using Xunit;

public class ReportTests
{
    [Fact]
    [Trait("Description", "Adding two and two returns four.")]
    [Trait("Category", "Unit")]
    public void PassingTest() => Assert.Equal(4, 2 + 2);

    [Fact]
    public void ConditionalFailure()
    {
        Assert.NotEqual("1", System.Environment.GetEnvironmentVariable("AZESP_TEST_FAILURE"));
    }

    [Fact(Skip = "Reporting fixture")]
    public void SkippedTest() { }
}
