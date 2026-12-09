using Xunit;

public class ReportTests
{
    [Fact]
    public void PassingTest() => Assert.Equal(4, 2 + 2);

    [Fact(Skip = "Reporting fixture")]
    public void SkippedTest() { }
}
