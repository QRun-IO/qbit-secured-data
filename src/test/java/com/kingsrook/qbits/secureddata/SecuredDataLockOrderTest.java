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
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import com.kingsrook.qbits.secureddata.breakglass.BreakGlassService;
import com.kingsrook.qbits.secureddata.metadata.SecuredDataTables;
import com.kingsrook.qbits.secureddata.reveal.RevealResult;
import com.kingsrook.qbits.secureddata.reveal.RevealService;
import com.kingsrook.qqq.backend.core.actions.permissions.fieldaccess.FieldAccessEvent;
import com.kingsrook.qqq.backend.core.actions.permissions.fieldaccess.FieldAccessEventType;
import com.kingsrook.qqq.backend.core.actions.permissions.fieldaccess.FieldAccessOutcome;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.model.data.QRecord;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.metadata.security.DataClassification;
import com.kingsrook.qqq.backend.core.model.metadata.tables.QTableMetaData;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import static com.kingsrook.qbits.secureddata.SecuredDataTestSupport.CLOCK;
import static com.kingsrook.qbits.secureddata.SecuredDataTestSupport.insert;
import static com.kingsrook.qbits.secureddata.SecuredDataTestSupport.logs;
import static com.kingsrook.qbits.secureddata.SecuredDataTestSupport.policyRow;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;


/*******************************************************************************
 ** A reveal, and the start, end and expiry of a break-glass session, hold the
 ** runtime's monitor from their first check to their last write, so that two of
 ** them cannot both pass a check (the daily allowance, one active session).
 ** Every other thread asks this QBit for a classification all the time: core
 ** asks for every field it decides on and for every filter criterion of every
 ** query, including the queries made inside this QBit's own writes.
 **
 ** When that question needed the same monitor, a thread that asked it while
 ** holding another of this QBit's locks could never be answered during a
 ** reveal that was about to need that lock: the access-log writer holds the
 ** anomaly counters' monitor while it inserts a row (the insert counts earlier
 ** rows and writes an audit, both queries with criteria), and a reveal inserts
 ** its own access-log row. Reveal: runtime, then counters. Writer: counters,
 ** then runtime. Both waited for ever, and so did every later request, since
 ** every request asks for a classification.
 **
 ** The rule rows now have a lock of their own that is held only while they are
 ** read. These tests run on a relational database (H2 in PostgreSQL mode, with
 ** the audit tables), where an insert really writes its audit. Each parks one
 ** thread inside the operation, holding the runtime's monitor, and requires
 ** the access-log writer and a classification question on other threads to
 ** finish meanwhile; then the parked operation finishes too. Without the fix
 ** the writer does not finish and the test fails after WAIT_SECONDS.
 *******************************************************************************/
@Timeout(180)
class SecuredDataLockOrderTest
{
   private static final long WAIT_SECONDS = 20;

   private final ExecutorService threads = Executors.newCachedThreadPool(work ->
   {
      Thread thread = new Thread(work, "lock-order-test");
      thread.setDaemon(true);
      return (thread);
   });

   private QInstance          instance;
   private SecuredDataRuntime runtime;
   private QSession           person;
   private QTableMetaData     reading;
   private Serializable       pk;

   private final CountDownLatch          parked  = new CountDownLatch(1);
   private final CountDownLatch          resume  = new CountDownLatch(1);
   private final AtomicReference<Thread> working = new AtomicReference<>();
   private final AtomicBoolean           heldTheRuntimesMonitor = new AtomicBoolean();



   /*******************************************************************************
    ** Let a parked thread go, then close; a runtime whose threads are stuck was
    ** already taken out of the list (see abandon).
    *******************************************************************************/
   @AfterEach
   void cleanup()
   {
      resume.countDown();
      threads.shutdownNow();
      RetentionTestSupport.close();
   }



   /*******************************************************************************
    ** A reveal in progress holds up neither the access-log writer nor a question.
    *******************************************************************************/
   @Test
   void theAccessLogWriterAndAClassificationQuestionFinishWhileARevealIsInProgress() throws Exception
   {
      setup();
      Future<RevealResult> reveal = parkInside(() -> new RevealService().reveal("reading", pk, "notes", null, "Synthetic reveal; lock order test."));

      othersFinishMeanwhile();

      resume.countDown();
      assertThat(reveal.get(WAIT_SECONDS, TimeUnit.SECONDS).value()).isEqualTo("test-notes");
      assertThat(logs()).extracting(row -> row.getValueString("event_type")).contains("EXACT_MATCH_FILTER", "REVEAL");
      assertThat(runtime.resolver().isRevealActive("reading", "notes", pk)).isTrue();
   }



   /*******************************************************************************
    ** The same for the start of a break-glass session, which holds the same monitor.
    *******************************************************************************/
   @Test
   void theAccessLogWriterAndAClassificationQuestionFinishWhileBreakGlassStarts() throws Exception
   {
      setup();
      person.getPermissions().add(BreakGlassService.START + ".hasAccess");
      Future<QRecord> started = parkInside(() -> new BreakGlassService().start("Synthetic break-glass session; lock order test.", 5, "reading", DataClassification.PHI));

      othersFinishMeanwhile();

      resume.countDown();
      assertThat(started.get(WAIT_SECONDS, TimeUnit.SECONDS).getValueString("status")).isEqualTo("ACTIVE");
      assertThat(logs()).extracting(row -> row.getValueString("event_type")).contains("EXACT_MATCH_FILTER", "BREAK_GLASS_START");
   }



   /*******************************************************************************
    ** A relational instance with audit tables; a PII field one policy makes
    ** revealable to the person; one row; and one search of that field waiting in
    ** the access-log queue, as it waits after a person filters a list by it.
    *******************************************************************************/
   private void setup() throws Exception
   {
      instance = RetentionTestSupport.setup();
      runtime = SecuredDataRuntime.current();
      person = QContext.getQSession();
      reading = instance.getTable("reading");
      insert(SecuredDataTables.POLICY, policyRow("secured_data.admin", "PII", "REVEALABLE"));
      pk = RetentionTestSupport.reading(120).getValue("id");

      runtime.resolver().onAccess(new FieldAccessEvent().withType(FieldAccessEventType.EXACT_MATCH_FILTER).withOutcome(FieldAccessOutcome.MATCH)
         .withTableName("reading").withFieldNames(List.of("notes")).withActionName("query").withRecordCount(1)
         .withSearchValueFingerprints(List.of(runtime.resolver().fingerprintSearchValue("known"))));
      assertThat(logs()).as("the search is queued, not yet written").extracting(row -> row.getValueString("event_type")).doesNotContain("EXACT_MATCH_FILTER");
   }



   /*******************************************************************************
    ** Run the operation as the person on another thread and return once it is
    ** parked at its first reading of the clock, which both operations make
    ** inside their synchronized block.
    *******************************************************************************/
   private <T> Future<T> parkInside(Callable<T> operation) throws Exception
   {
      CLOCK.beforeInstant = () ->
      {
         if(Thread.currentThread() == working.get() && parked.getCount() == 1)
         {
            heldTheRuntimesMonitor.set(Thread.holdsLock(runtime));
            parked.countDown();
            try
            {
               resume.await();
            }
            catch(InterruptedException e)
            {
               Thread.currentThread().interrupt();
            }
         }
      };
      Future<T> future = threads.submit(() ->
      {
         QContext.init(instance, person);
         try
         {
            working.set(Thread.currentThread());
            return (operation.call());
         }
         finally
         {
            QContext.clear();
         }
      });
      assertThat(parked.await(WAIT_SECONDS, TimeUnit.SECONDS)).as("the operation read the clock").isTrue();
      assertThat(heldTheRuntimesMonitor).as("the operation is parked holding the runtime's monitor").isTrue();
      return (future);
   }



   /*******************************************************************************
    ** While the operation is parked: the access-log writer drains its queue (what
    ** its worker does on every tick), and a thread that holds no lock is told
    ** the classification of a field and the active retention rules.
    *******************************************************************************/
   private void othersFinishMeanwhile() throws Exception
   {
      Future<?> writer = threads.submit(() -> runtime.logger().flush());
      Future<DataClassification> question = threads.submit(() ->
      {
         QContext.init(instance, person);
         try
         {
            runtime.activeRetentionRules();
            return (SecuredDataClassifications.effective(reading, "notes"));
         }
         finally
         {
            QContext.clear();
         }
      });

      try
      {
         writer.get(WAIT_SECONDS, TimeUnit.SECONDS);
         assertThat(question.get(WAIT_SECONDS, TimeUnit.SECONDS)).isEqualTo(DataClassification.PII);
      }
      catch(TimeoutException e)
      {
         abandon();
         fail("A thread waited " + WAIT_SECONDS + " seconds for the monitor the parked operation holds (writer done: " + writer.isDone() + ", question done: " + question.isDone()
            + "): the operation needs the lock that thread holds next, so neither would ever finish");
      }
   }



   /*******************************************************************************
    ** Threads of this runtime are stuck holding its locks: closing it would wait
    ** for them, so it is left to the daemon threads instead of being closed.
    *******************************************************************************/
   private void abandon()
   {
      SecuredDataTestSupport.RUNTIMES.remove(runtime);
   }
}
