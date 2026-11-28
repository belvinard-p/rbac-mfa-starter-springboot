# ---- build
FROM eclipse-temurin:21-jdk AS build
WORKDIR /app
COPY .mvn .mvn
COPY mvnw pom.xml ./
# "sh mvnw" works even when the checkout lost the executable bit.
RUN sh mvnw -B -ntp dependency:go-offline
COPY src src
RUN sh mvnw -B -ntp -DskipTests package

# ---- run
FROM eclipse-temurin:21-jre
WORKDIR /app
RUN useradd --system --no-create-home app
COPY --from=build /app/target/*.jar app.jar
USER app
# Behind a proxy (Render), so that generated addresses use https.
ENV SERVER_FORWARD_HEADERS_STRATEGY=framework
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=70 -XX:+UseSerialGC"
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
