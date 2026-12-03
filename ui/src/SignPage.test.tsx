import { afterEach, describe, expect, it, vi } from "vitest";
import { sendBack } from "./signing";

describe("the signer's page when they are done", () => {
  afterEach(() => vi.useRealTimers());

  it("goes back to the return address after signing", () => {
    vi.useFakeTimers();
    const assign = vi.fn();
    sendBack("https://erp.acme.test/forms/f/x?signed=1", false, assign);
    vi.advanceTimersByTime(1499);
    expect(assign).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(assign).toHaveBeenCalledWith("https://erp.acme.test/forms/f/x?signed=1");
  });

  it("stays when framed or when no address was given", () => {
    vi.useFakeTimers();
    const assign = vi.fn();
    expect(sendBack("https://erp.acme.test/x", true, assign)).toBeUndefined();
    expect(sendBack(null, false, assign)).toBeUndefined();
    vi.advanceTimersByTime(5000);
    expect(assign).not.toHaveBeenCalled();
  });
});
