using WFR.Core.Sensitive;

namespace WFR.Core.Tests;

public class PasswordPolicyTests
{
    [Theory]
    [InlineData("Abcdef12")]
    [InlineData("Jelszó2026Hosszabb")]
    [InlineData("aB3aaaaa")]
    public void ValidPasswords_AreAccepted(string password)
    {
        Assert.True(PasswordPolicy.IsValid(password));
        Assert.Empty(PasswordPolicy.Validate(password));
    }

    [Fact]
    public void TooShort_IsRejected()
    {
        var problems = PasswordPolicy.Validate("Abc1234"); // 7 karakter
        Assert.Single(problems);
        Assert.Contains(PasswordPolicy.MinimumLength.ToString(), problems[0]);
    }

    [Fact]
    public void ExactlyMinimumLength_IsAccepted() =>
        Assert.True(PasswordPolicy.IsValid("Abcdefg1"));

    [Theory]
    [InlineData("ABCDEFG1", "kisbetű")]
    [InlineData("abcdefg1", "nagybetű")]
    [InlineData("Abcdefgh", "szám")]
    public void MissingCharacterClass_IsReported(string password, string expected)
    {
        var problems = PasswordPolicy.Validate(password);
        Assert.Single(problems);
        Assert.Contains(expected, problems[0]);
    }

    [Fact]
    public void EmptyPassword_ReportsAllProblems()
    {
        Assert.Equal(4, PasswordPolicy.Validate("").Count);
        Assert.False(PasswordPolicy.IsValid(""));
    }
}
