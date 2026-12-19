// Intentional bugs for demonstrating ReviewBot. Do not use in production.
public class BuggyExample {
    public static void main(String[] args) {
        String name = null;
        System.out.println(name.length());
        try {
            Integer.parseInt("not a number");
        } catch (NumberFormatException e) {
        }
    }
}
