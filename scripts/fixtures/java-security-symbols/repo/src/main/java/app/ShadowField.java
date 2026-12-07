package app;

/** S07: a parameter must shadow the field so the receiver type is the parameter, not the field. */
public class ShadowField {
  private java.sql.Statement field;

  void viaField(String input) throws Exception {
    field.executeQuery("SELECT " + input);
  }

  void viaShadow(app.db.Statement field, String input) {
    field.executeQuery(input);
  }
}
