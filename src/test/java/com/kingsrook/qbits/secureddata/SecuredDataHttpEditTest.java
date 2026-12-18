/*
 * Copyright (c) 2021-2025 Kingsrook, LLC
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * QQQ - Low-code Application Framework for Engineers.
 * Copyright (C) 2021-2025.  Kingsrook, LLC
 * 651 N Broad St Ste 205 # 6917 | Middletown DE 19709 | United States
 * contact@kingsrook.com
 * https://github.com/Kingsrook/
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.kingsrook.qbits.secureddata;


import java.io.Serializable;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import com.kingsrook.qbits.secureddata.metadata.SecuredDataTables;
import com.kingsrook.qqq.backend.core.instances.AbstractQQQApplication;
import com.kingsrook.qqq.backend.core.model.data.QRecord;
import com.kingsrook.qqq.backend.core.model.metadata.QAuthenticationType;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.metadata.code.QCodeReference;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import com.kingsrook.qqq.backend.core.modules.authentication.QAuthenticationModuleCustomizerInterface;
import com.kingsrook.qqq.middleware.javalin.QApplicationJavalinServer;
import com.kingsrook.qqq.middleware.javalin.QJavalinImplementation;
import org.h2.util.DateTimeUtils;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static com.kingsrook.qbits.secureddata.SecuredDataTestSupport.CLOCK;
import static com.kingsrook.qbits.secureddata.SecuredDataTestSupport.NOW;
import static com.kingsrook.qbits.secureddata.SecuredDataTestSupport.insert;
import static com.kingsrook.qbits.secureddata.SecuredDataTestSupport.policyRow;
import static org.assertj.core.api.Assertions.assertThat;


/*******************************************************************************
 ** A person edits a row of the QBit over HTTP, a day after it was written. The
 ** request names the row by the id in its path, which arrives as text, while
 ** the stored id is a number: the edit must still be an edit of that row. A
 ** table with a modify date is edited the way a client that knows record
 ** versions edits it, with the changed values only and the version it read.
 *******************************************************************************/
class SecuredDataHttpEditTest
{
   private QApplicationJavalinServer server;
   private int port;
   private final TimeZone zone = TimeZone.getDefault();



   /*******************************************************************************
    ** These tests run in UTC, whatever the zone of the machine. Core compares the
    ** version a client sends with the stored modify date in the database, and
    ** where the default zone of the JVM is not UTC that comparison never matches
    ** (a version is then refused with 409 for a row nobody changed). That is
    ** core's to fix. It is kept out of what is tested here, which is that an
    ** edit is an edit of its row. The test database keeps the zone it first saw,
    ** so it is told of each change.
    *******************************************************************************/
   @BeforeEach
   void utc()
   {
      TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
      DateTimeUtils.resetCalendar();
   }



   /*******************************************************************************
    ** Cleanup.
    *******************************************************************************/
   @AfterEach
   void cleanup()
   {
      TimeZone.setDefault(zone);
      DateTimeUtils.resetCalendar();
      if(server != null)
      {
         server.stop();
      }
      QJavalinImplementation.setSessionCookieHttpOnly(false);
      RetentionTestSupport.close();
   }



   /*******************************************************************************
    ** The session of every request: an administrator of the QBit.
    *******************************************************************************/
   public static class Sessions implements QAuthenticationModuleCustomizerInterface
   {
      /*******************************************************************************
       ** Customize session.
       *******************************************************************************/
      public void customizeSession(QInstance instance, QSession session, Map<String, Object> context)
      {
         session.setPermissions(Set.of("secured_data.admin", "secured_data.hasAccess", "secured_data.retention", "reading.read", "reading.write"));
      }
   }



   /*******************************************************************************
    ** Serve the instance, a day after its rows were written.
    *******************************************************************************/
   private void serveADayLater(QInstance instance) throws Exception
   {
      instance.getAuthentication().setType(QAuthenticationType.MOCK);
      instance.getAuthentication().setCustomizer(new QCodeReference(Sessions.class));
      server = new QApplicationJavalinServer(new AbstractQQQApplication()
      {
         public QInstance defineQInstance()
         {
            return (instance);
         }
      }).withPort(0).withServeFrontendNext(false).withServeFrontendMaterialDashboard(false).withServeLegacyUnversionedMiddlewareAPI(false).withStrictUiApiRoutes(true);
      server.start();
      var serviceField = QApplicationJavalinServer.class.getDeclaredField("service");
      serviceField.setAccessible(true);
      port = ((io.javalin.Javalin) serviceField.get(server)).port();
      CLOCK.now = NOW.plusSeconds(86400);
   }



   /*******************************************************************************
    ** Request.
    *******************************************************************************/
   private HttpResponse<String> request(String method, String path, String body) throws Exception
   {
      var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/qqq/v1" + path)).header("Cookie", "sessionUUID=edit-user");
      if(body != null)
      {
         builder.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(body));
      }
      return (HttpClient.newHttpClient().send(builder.build(), HttpResponse.BodyHandlers.ofString()));
   }



   /*******************************************************************************
    ** The version a client reads with a row: the value of its modify date.
    *******************************************************************************/
   private String version(String table, Serializable id, String modifyDate) throws Exception
   {
      HttpResponse<String> get = request("GET", "/table/" + table + "/" + id, null);
      assertThat(get.statusCode()).as(get.body()).isEqualTo(200);
      JSONObject body = new JSONObject(get.body());
      JSONObject values = body.has("record") ? body.getJSONObject("record").getJSONObject("values") : body.getJSONObject("values");
      return (values.isNull(modifyDate) ? null : String.valueOf(values.get(modifyDate)));
   }



   /*******************************************************************************
    ** Edit a row: the changed values, and the version that was read where the
    ** client sends one.
    *******************************************************************************/
   private HttpResponse<String> patch(String table, Serializable id, String version, String body) throws Exception
   {
      return (request("PATCH", "/table/" + table + "/" + id + (version == null ? "" : "?expectedVersion=" + URLEncoder.encode(version, StandardCharsets.UTF_8)), body));
   }



   /*******************************************************************************
    ** One row as the database holds it, column by column.
    *******************************************************************************/
   private static Map<String, String> stored(String table, Serializable id) throws Exception
   {
      try(Connection connection = DriverManager.getConnection(SecuredDataStandardDatesTest.url(), "sa", ""))
      {
         return (SecuredDataStandardDatesTest.rows(connection, table, false).stream().filter(row -> String.valueOf(id).equals(row.get("id"))).findFirst().orElseThrow());
      }
   }



   /*******************************************************************************
    ** The columns an edit must leave as they were.
    *******************************************************************************/
   private static void assertKept(Map<String, String> before, Map<String, String> after, String... columns)
   {
      for(String column : columns)
      {
         assertThat(before.get(column)).as(column + " before").isNotNull();
         assertThat(after.get(column)).as(column).isEqualTo(before.get(column));
      }
   }



   /*******************************************************************************
    ** The reason of a hold is edited: only the reason is sent, with the version.
    ** The hold stays the hold it was, and the version it was edited with is then
    ** no longer its version.
    *******************************************************************************/
   @Test
   void aPersonEditsTheReasonOfAHold() throws Exception
   {
      QInstance instance = RetentionTestSupport.setup();
      Serializable id = insert(SecuredDataTables.LEGAL_HOLD, new QRecord().withValue("table_name", "reading").withValue("reason", "Preservation")).getValue("id");
      serveADayLater(instance);
      Map<String, String> placed = stored(SecuredDataTables.LEGAL_HOLD, id);
      String version = version(SecuredDataTables.LEGAL_HOLD, id, "modifyDate");
      assertThat(version).isNotNull();

      HttpResponse<String> edit = patch(SecuredDataTables.LEGAL_HOLD, id, version, "{\"reason\":\"Preservation, extended\"}");
      assertThat(edit.statusCode()).as(edit.body()).isEqualTo(200);
      Map<String, String> edited = stored(SecuredDataTables.LEGAL_HOLD, id);
      assertThat(edited.get("reason")).isEqualTo("Preservation, extended");
      assertKept(placed, edited, "table_name", "status", "placed_at", "placed_by", "create_date");
      assertThat(edited.get("released_at")).isNull();
      assertThat(edited.get("modify_date")).isNotNull().isNotEqualTo(placed.get("modify_date"));

      HttpResponse<String> stale = patch(SecuredDataTables.LEGAL_HOLD, id, version, "{\"reason\":\"Preservation, extended again\"}");
      assertThat(stale.statusCode()).as(stale.body()).isEqualTo(409);
      assertThat(stored(SecuredDataTables.LEGAL_HOLD, id)).isEqualTo(edited);
   }



   /*******************************************************************************
    ** A hold is released a day after it was placed: when and by whom it was
    ** placed, and its create date, are those of the day it was placed.
    *******************************************************************************/
   @Test
   void aHoldReleasedADayLaterKeepsWhenAndByWhomItWasPlaced() throws Exception
   {
      QInstance instance = RetentionTestSupport.setup();
      Serializable id = insert(SecuredDataTables.LEGAL_HOLD, new QRecord().withValue("table_name", "reading").withValue("record_id", "7").withValue("reason", "Preservation")).getValue("id");
      serveADayLater(instance);
      Map<String, String> placed = stored(SecuredDataTables.LEGAL_HOLD, id);

      HttpResponse<String> release = patch(SecuredDataTables.LEGAL_HOLD, id, version(SecuredDataTables.LEGAL_HOLD, id, "modifyDate"), "{\"status\":\"RELEASED\"}");
      assertThat(release.statusCode()).as(release.body()).isEqualTo(200);
      Map<String, String> released = stored(SecuredDataTables.LEGAL_HOLD, id);
      assertThat(released.get("status")).isEqualTo("RELEASED");
      assertKept(placed, released, "table_name", "record_id", "reason", "placed_at", "placed_by", "create_date");
      assertThat(released.get("released_at")).isNotNull().isNotEqualTo(placed.get("placed_at"));
      assertThat(released.get("released_by")).isNotNull();
      assertThat(released.get("modify_date")).isNotNull().isNotEqualTo(placed.get("modify_date"));
   }



   /*******************************************************************************
    ** A classification is edited by a client that sends its table and field back
    ** with the change: the row is not taken for a second classification of the
    ** same field, and it keeps its create date.
    *******************************************************************************/
   @Test
   void aClassificationIsEditedNamingItsTableAndField() throws Exception
   {
      QInstance instance = RetentionTestSupport.setup();
      Serializable id = insert(SecuredDataTables.CLASSIFICATION, new QRecord().withValue("table_name", "reading").withValue("field_name", "notes").withValue("classification", "PII")).getValue("id");
      serveADayLater(instance);
      Map<String, String> written = stored(SecuredDataTables.CLASSIFICATION, id);

      HttpResponse<String> edit = patch(SecuredDataTables.CLASSIFICATION, id, null, "{\"table_name\":\"reading\",\"field_name\":\"notes\",\"classification\":\"PHI\"}");
      assertThat(edit.statusCode()).as(edit.body()).isEqualTo(200);
      Map<String, String> edited = stored(SecuredDataTables.CLASSIFICATION, id);
      assertThat(edited.get("classification")).isEqualTo("PHI");
      assertKept(written, edited, "table_name", "field_name", "create_date");
      assertThat(edited.get("modify_date")).isNotNull().isNotEqualTo(written.get("modify_date"));
   }



   /*******************************************************************************
    ** A policy and a retention rule are renamed: each keeps its create date and
    ** everything else it had, and the rule is validated as the rule it is.
    *******************************************************************************/
   @Test
   void aRenamedPolicyOrRetentionRuleKeepsItsCreateDate() throws Exception
   {
      QInstance instance = RetentionTestSupport.setup();
      Serializable policy = insert(SecuredDataTables.POLICY, policyRow("cs_admin", "PII", "REVEALABLE")).getValue("id");
      Serializable rule = RetentionTestSupport.rule("OVERWRITE_TEXT", "secret").getValue("id");
      serveADayLater(instance);
      Map<String, String> policyWritten = stored(SecuredDataTables.POLICY, policy);
      Map<String, String> ruleWritten = stored(SecuredDataTables.RETENTION_RULE, rule);

      HttpResponse<String> policyEdit = patch(SecuredDataTables.POLICY, policy, null, "{\"name\":\"renamed\"}");
      assertThat(policyEdit.statusCode()).as(policyEdit.body()).isEqualTo(200);
      Map<String, String> policyEdited = stored(SecuredDataTables.POLICY, policy);
      assertThat(policyEdited.get("name")).isEqualTo("renamed");
      assertKept(policyWritten, policyEdited, "permission_name", "classification", "tier", "create_date");
      assertThat(policyEdited.get("modify_date")).isNotNull().isNotEqualTo(policyWritten.get("modify_date"));

      HttpResponse<String> ruleEdit = patch(SecuredDataTables.RETENTION_RULE, rule, null, "{\"name\":\"renamed\"}");
      assertThat(ruleEdit.statusCode()).as(ruleEdit.body()).isEqualTo(200);
      Map<String, String> ruleEdited = stored(SecuredDataTables.RETENTION_RULE, rule);
      assertThat(ruleEdited.get("name")).isEqualTo("renamed");
      assertKept(ruleWritten, ruleEdited, "table_name", "field_names", "age_field_name", "action", "create_date");
      assertThat(ruleEdited.get("modify_date")).isNotNull().isNotEqualTo(ruleWritten.get("modify_date"));
   }



   /*******************************************************************************
    ** A row that has neither date, as a row is that was written before the two
    ** columns existed and was not given its own time afterwards: it is read and
    ** edited like any other, and gets a modify date when it is changed.
    *******************************************************************************/
   @Test
   void aRowWithoutDatesIsReadAndEdited() throws Exception
   {
      QInstance instance = RetentionTestSupport.setup();
      Serializable id = insert(SecuredDataTables.LEGAL_HOLD, new QRecord().withValue("table_name", "reading").withValue("reason", "Preservation")).getValue("id");
      try(Connection connection = DriverManager.getConnection(SecuredDataStandardDatesTest.url(), "sa", ""))
      {
         for(String table : List.of(SecuredDataTables.LEGAL_HOLD, SecuredDataTables.ACCESS_LOG, SecuredDataTables.BREAK_GLASS))
         {
            connection.createStatement().execute("UPDATE " + table + " SET create_date = NULL, modify_date = NULL");
         }
      }
      serveADayLater(instance);
      assertThat(version(SecuredDataTables.LEGAL_HOLD, id, "modifyDate")).isNull();

      HttpResponse<String> edit = patch(SecuredDataTables.LEGAL_HOLD, id, null, "{\"reason\":\"Preservation, extended\"}");
      assertThat(edit.statusCode()).as(edit.body()).isEqualTo(200);
      Map<String, String> edited = stored(SecuredDataTables.LEGAL_HOLD, id);
      assertThat(edited.get("reason")).isEqualTo("Preservation, extended");
      assertThat(edited.get("create_date")).isNull();
      assertThat(edited.get("modify_date")).isNotNull();
      assertThat(version(SecuredDataTables.LEGAL_HOLD, id, "modifyDate")).isNotNull();
   }
}
