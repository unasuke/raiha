require "test_helper"
require "raiha/runtime"

# The budget of the traces on threads, spent and given back by drivers
# that each hold a lock of their own.
class RaihaRuntimeThreadedBudgetTest < Minitest::Test
  def test_given_back_from_any_thread
    budget = Raiha::Runtime::Threaded::Budget.new(max_bytes: 4000)
    Array.new(4) do
      Thread.new do
        1000.times do
          budget.spend(1)
          budget.refund(1)
        end
        budget.spend(1000)
      end
    end.each(&:join)
    assert_equal 4000, budget.spent
    assert_raises(ArgumentError) { budget.refund(4001) }
    budget.refund(4000)
    assert_equal 0, budget.spent
  end
end
